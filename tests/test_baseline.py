import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import mock

from vigia import scanner
from vigia.pyresolve import ResolveError


def f(id_, name, source="requirements.txt"):
    return NS(id=id_, severity="high", dep=NS(name=name, source=source))


class DepsBaselineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name)
        git = lambda *a: subprocess.run(["git", "-C", str(self.repo), *a], check=True, capture_output=True)
        git("init", "-q", "-b", "develop")
        git("config", "user.email", "t@t")
        git("config", "user.name", "t")
        (self.repo / "svc").mkdir()
        (self.repo / "svc" / "requirements.txt").write_text("requests==2.19.0\n")
        git("add", ".")
        git("commit", "-qm", "base")
        git("checkout", "-q", "-b", "feat")
        (self.repo / "svc" / "requirements.txt").write_text("requests==2.19.1\nurllib3==1.26.20\n")
        git("commit", "-qam", "pr")

    def tearDown(self):
        self.tmp.cleanup()

    def test_only_new_findings_count_and_base_tree_is_the_ref(self):
        seen = {}

        def fake_scan(target, **kw):
            seen["text"] = (target / "requirements.txt").read_text()
            # mesma falha em outra versão do requests: continua sendo a mesma
            return NS(findings=[f("GHSA-req", "Requests"), f("GHSA-old", "requests")])

        result = NS(findings=[f("GHSA-req", "requests"), f("GHSA-u1", "urllib3"), f("GHSA-u2", "urllib3")],
                    preexisting=[], baseline=None)
        with mock.patch.object(scanner, "scan", side_effect=fake_scan):
            scanner.apply_baseline(result, self.repo / "svc", "develop")
        self.assertEqual(seen["text"], "requests==2.19.0\n")
        self.assertEqual([x.id for x in result.findings], ["GHSA-u1", "GHSA-u2"])
        self.assertEqual([x.id for x in result.preexisting], ["GHSA-req"])
        self.assertEqual(len(result.baseline), 40)

    def test_path_missing_in_base_means_everything_is_new(self):
        (self.repo / "novo").mkdir()
        (self.repo / "novo" / "requirements.txt").write_text("urllib3==1.26.20\n")
        subprocess.run(["git", "-C", str(self.repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "-qm", "novo"], check=True)
        result = NS(findings=[f("GHSA-u1", "urllib3")], preexisting=[], baseline=None)
        with mock.patch.object(scanner, "scan", side_effect=AssertionError("não devia analisar")):
            scanner.apply_baseline(result, self.repo / "novo", "develop")
        self.assertEqual(len(result.findings), 1)

    def test_unknown_ref_is_an_error(self):
        result = NS(findings=[], preexisting=[], baseline=None)
        with self.assertRaises(ResolveError):
            scanner.apply_baseline(result, self.repo / "svc", "nao-existe")


if __name__ == "__main__":
    unittest.main()
