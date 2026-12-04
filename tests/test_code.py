import os
import unittest
from pathlib import Path

from vigia.code import code_severity, load_code_ignores, parse_results, _ignored


def res(rule, path, line, sev, cls, cwe, conf="MEDIUM"):
    return {"check_id": f"lang.pack.{rule}", "path": os.path.abspath(path),
            "start": {"line": line, "col": 1}, "end": {"line": line, "col": 10},
            "extra": {"severity": sev, "message": f"msg {rule}",
                      "metadata": {"vulnerability_class": [cls], "cwe": [cwe], "confidence": conf,
                                   "shortlink": f"https://sg.run/{rule}"}}}


class SeverityMappingTests(unittest.TestCase):
    def test_semgrep_to_snyk_code_levels(self):
        self.assertEqual(code_severity("ERROR", "src/app.py"), ("high", False))
        self.assertEqual(code_severity("CRITICAL", "src/app.py"), ("high", False))  # sem crítica, como no Snyk Code
        self.assertEqual(code_severity("WARNING", "src/app.py"), ("medium", False))
        self.assertEqual(code_severity("INFO", "src/app.py"), ("low", False))

    def test_test_code_is_low(self):
        self.assertEqual(code_severity("ERROR", "tests/test_app.py"), ("low", True))
        self.assertEqual(code_severity("ERROR", "src/__tests__/x.js"), ("low", True))
        self.assertEqual(code_severity("ERROR", "src/app.spec.ts"), ("high", False))


class GroupingTests(unittest.TestCase):
    def test_merges_same_line_same_class(self):
        data = {"results": [
            res("subprocess-injection", "app.py", 23, "ERROR", "Command Injection", "CWE-78: OS", "HIGH"),
            res("dangerous-subprocess-use", "app.py", 23, "ERROR", "Command Injection", "CWE-78: OS"),
            res("subprocess-shell-true", "app.py", 23, "WARNING", "Command Injection", "CWE-78: OS"),
            res("direct-response-write", "app.py", 11, "WARNING", "Cross-Site-Scripting (XSS)", "CWE-79: XSS"),
            res("eval-detected", "app.py", 11, "ERROR", "Code Injection", "CWE-95: Eval"),
        ]}
        out = parse_results(data, Path("."))
        self.assertEqual(len(out), 3)
        cmd = next(f for f in out if f.line == 23)
        self.assertEqual(cmd.rule, "subprocess-injection")  # maior severidade + maior confiança
        self.assertEqual(len(cmd.rules), 3)
        self.assertEqual(cmd.title, "Command Injection")
        self.assertEqual([f.severity for f in out], ["high", "high", "medium"])

    def test_ignore_by_rule_and_path(self):
        f = parse_results({"results": [res("eval-detected", "app.py", 1, "ERROR", "Code Injection", "CWE-95")]},
                          Path("."))[0]
        self.assertTrue(_ignored(f, {"eval-detected"}))
        self.assertTrue(_ignored(f, {f"eval-detected:{f.path}"}))
        self.assertFalse(_ignored(f, {"eval-detected:outro.py"}))

    def test_load_code_ignores(self):
        tmp = Path(self.id().replace(".", "_") + ".ignore")
        tmp.write_text("GHSA-x\ncode:eval-detected  # motivo\ncode:debug-enabled:app.py\n")
        try:
            self.assertEqual(load_code_ignores(tmp), {"eval-detected", "debug-enabled:app.py"})
        finally:
            tmp.unlink()


    def test_resolve_baseline_uses_merge_base(self):
        import subprocess
        import tempfile
        from vigia.code import SemgrepError, resolve_baseline

        def git(*a):
            return subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@t", *a],
                                  check=True, capture_output=True, text=True).stdout.strip()
        with tempfile.TemporaryDirectory() as d:
            git("init", "-q", "-b", "develop")
            git("commit", "-q", "--allow-empty", "-m", "base")
            fork = git("rev-parse", "HEAD")
            git("checkout", "-q", "-b", "feature")
            git("commit", "-q", "--allow-empty", "-m", "pr")
            git("checkout", "-q", "develop")
            git("commit", "-q", "--allow-empty", "-m", "develop avançou")
            git("checkout", "-q", "feature")
            commit, root = resolve_baseline(Path(d), "develop")
            self.assertEqual(commit, fork)
            self.assertEqual(root.resolve(), Path(d).resolve())
            with self.assertRaises(SemgrepError):
                resolve_baseline(Path(d), "nao-existe")


if __name__ == "__main__":
    unittest.main()
