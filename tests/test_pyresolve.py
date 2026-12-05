import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vigia import pyresolve
from vigia.pyresolve import ResolveError, deps_from_report, environment_dependencies, unpinned

REPORT = {"install": [
    {"download_info": {"url": "https://files.pythonhosted.org/requests-2.34.2-py3-none-any.whl"},
     "requested": True,
     "metadata": {"name": "requests", "version": "2.34.2",
                  "requires_dist": ["urllib3<3,>=1.21.1", "idna<4,>=2.5", "PySocks!=1.5.7; extra == 'socks'"]}},
    {"download_info": {"url": "https://files.pythonhosted.org/urllib3-1.26.20-py2.py3-none-any.whl"},
     "requested": False, "metadata": {"name": "urllib3", "version": "1.26.20", "requires_dist": None}},
    {"download_info": {"url": "https://files.pythonhosted.org/idna-3.10-py3-none-any.whl"},
     "requested": False, "metadata": {"name": "IDNA", "version": "3.10"}},
    {"download_info": {"url": "file:///repo/libs/interno", "dir_info": {}},
     "requested": True, "metadata": {"name": "interno", "version": "0.1"}},
]}


class ReportTests(unittest.TestCase):
    def test_transitives_with_path_and_local_skipped(self):
        deps = {d.name: d for d in deps_from_report(REPORT, "svc/requirements.txt")}
        self.assertEqual(set(deps), {"requests", "urllib3", "idna"})  # projeto local fica de fora
        self.assertTrue(deps["requests"].direct)
        self.assertFalse(deps["urllib3"].direct)
        self.assertEqual(deps["urllib3"].via, ("requests@2.34.2",))
        self.assertEqual(deps["urllib3"].source, "svc/requirements.txt")


class RequirementsTextTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        (self.d / "base.txt").write_text("requests>=2.33\nflask==3.0.0  # fixo\n")
        (self.d / "requirements.txt").write_text(
            "-r base.txt\n-c constraints.txt\nnumpy\nuvicorn[standard]==0.27.1\npydantic>=2,<3\n"
            "privado==1.0\n./libs/local\n-e .\n# comentário\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_unpinned_follows_includes(self):
        self.assertEqual(unpinned(self.d / "requirements.txt"), ["numpy", "pydantic", "requests"])

    def test_flatten_inlines_and_drops(self):
        lines = pyresolve._flatten(self.d / "requirements.txt", {"privado"})
        self.assertIn("requests>=2.33", lines)  # veio do -r inline
        self.assertNotIn("privado==1.0", lines)
        self.assertTrue(any(ln.startswith("-c ") and ln.endswith("constraints.txt") and os.path.isabs(ln[3:])
                            for ln in lines))

    def test_retry_drops_missing_package(self):
        calls = []

        def fake_pip(args, cwd, python, timeout):
            calls.append(args)
            if len(calls) == 1:
                raise ResolveError("ERROR: No matching distribution found for privado==1.0")
            return REPORT

        with mock.patch.object(pyresolve, "check_resolver", return_value="3.12.0"), \
                mock.patch.object(pyresolve, "python_info", return_value=("3.12.0", (24, 0))), \
                mock.patch.object(pyresolve, "_run_pip", side_effect=fake_pip):
            deps, dropped, _ = pyresolve.resolve_requirements(self.d / "requirements.txt", "r.txt", "py",
                                                           use_cache=False)
        self.assertEqual(dropped, ["privado"])
        self.assertEqual(len(calls), 2)
        self.assertIn("urllib3", {d.name for d in deps})

    def _resolve_with(self, fake):
        with mock.patch.object(pyresolve, "check_resolver", return_value="3.12.0"), \
                mock.patch.object(pyresolve, "python_info", return_value=("3.12.0", (24, 0))), \
                mock.patch.object(pyresolve, "_run_pip", side_effect=fake):
            return pyresolve.resolve_requirements(self.d / "requirements.txt", "r.txt", "py", use_cache=False)

    def test_sibling_constraints_go_in_as_c(self):
        (self.d / "constraints.txt").write_text("urllib3==1.26.20\nrequests==2.34.2\n")
        calls = []
        deps, _, used = self._resolve_with(lambda args, *a: calls.append(args) or REPORT)
        self.assertEqual(used, ["constraints.txt"])
        self.assertIn(str((self.d / "constraints.txt").resolve()), calls[0])
        self.assertEqual(pyresolve.constrained_names([self.d / "constraints.txt"]), {"urllib3", "requests"})

    def test_conflicting_constraints_fall_back_without_them(self):
        (self.d / "constraints.txt").write_text("requests==1.0\n")
        calls = []

        def fake(args, *a):
            calls.append(args)
            if "-c" in args and str((self.d / "constraints.txt").resolve()) in args:
                raise ResolveError("ERROR: ResolutionImpossible: conflicting dependencies")
            return REPORT
        _, _, used = self._resolve_with(fake)
        self.assertEqual(used, [])
        self.assertEqual(len(calls), 2)

    def test_pip_error_hides_index_credentials(self):
        msg = pyresolve._pip_error("ERROR: 401 for https://user:s3cr3t@pypi.empresa/simple/x")
        self.assertNotIn("s3cr3t", msg)


class EnvironmentTests(unittest.TestCase):
    def test_reads_site_packages_without_running_python(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp) / "lib" / "python3.12" / "site-packages"
            for name, ver, req in (("requests", "2.34.2", "Requires-Dist: urllib3<3,>=1.21.1\n"),
                                   ("urllib3", "1.26.20", "")):
                di = site / f"{name}-{ver}.dist-info"
                di.mkdir(parents=True)
                (di / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {ver}\n{req}")
            deps = {d.name: d for d in environment_dependencies(Path(tmp), ".venv")}
        self.assertEqual(deps["urllib3"].version, "1.26.20")
        self.assertEqual(deps["urllib3"].via, ("requests@2.34.2",))
        self.assertTrue(deps["requests"].direct)

    def test_missing_env_is_an_error(self):
        with self.assertRaises(ResolveError):
            environment_dependencies(Path("/nao/existe/vigia"), "x")


class ScanFallbackTests(unittest.TestCase):
    def test_without_pip_falls_back_to_pinned_and_warns(self):
        from vigia import scanner
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "requirements.txt").write_text("requests>=2.33\nflask==3.0.0\n")
            with mock.patch.dict(os.environ, {"VIGIA_PYTHON": "/nao/existe/python"}), \
                    mock.patch.object(scanner.osv, "query_batch", side_effect=lambda deps: [[] for _ in deps]):
                pyresolve.python_info.cache_clear()
                result = scanner.scan(Path(tmp), parent_upgrades=False)
        self.assertEqual({(d.name, d.version) for d in result.dependencies}, {("flask", "3.0.0")})
        self.assertTrue(any(h.startswith("⚠ Não foi possível usar o pip") for h in result.hints))
        self.assertTrue(any("requests" in h for h in result.hints))


if __name__ == "__main__":
    unittest.main()
