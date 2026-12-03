import unittest
from pathlib import Path

from vigia import parsers
from vigia.scanner import _dedupe, _recommend, version_key
from vigia.severity import assess, cvss3_score, passes

F = Path(__file__).parent / "fixtures"


def pairs(deps):
    return {(d.name, d.version) for d in deps}


class ParserTests(unittest.TestCase):
    def test_yarn(self):
        self.assertEqual(pairs(parsers.parse_yarn_lock(F / "yarn.lock")),
                         {("@babel/core", "7.12.3"), ("lodash", "4.17.15")})

    def test_pnpm(self):
        self.assertEqual(pairs(parsers.parse_pnpm_lock(F / "pnpm-lock.yaml")),
                         {("@types/node", "20.1.0"), ("lodash", "4.17.15"), ("react-dom", "18.2.0")})

    def test_poetry_dev_flag(self):
        deps = {d.name: d for d in parsers.parse_poetry_lock(F / "poetry.lock")}
        self.assertEqual(deps["django"].version, "3.2.0")
        self.assertTrue(deps["pytest"].dev)

    def test_cargo_skips_local_crate(self):
        self.assertEqual(pairs(parsers.parse_cargo_lock(F / "Cargo.lock")), {("smallvec", "1.6.0")})

    def test_gemfile_strips_platform(self):
        self.assertEqual(pairs(parsers.parse_gemfile_lock(F / "Gemfile.lock")),
                         {("nokogiri", "1.10.0"), ("rack", "2.0.0")})

    def test_composer(self):
        deps = parsers.parse_composer_lock(F / "composer.lock")
        self.assertIn(("guzzlehttp/guzzle", "7.4.0"), pairs(deps))
        self.assertTrue(next(d for d in deps if d.name == "phpunit/phpunit").dev)

    def test_pom_resolves_properties(self):
        deps = {d.name: d for d in parsers.parse_pom(F / "pom.xml")}
        self.assertEqual(deps["org.apache.logging.log4j:log4j-core"].version, "2.14.1")
        self.assertTrue(deps["junit:junit"].dev)

    def test_requirements_include_extras_markers(self):
        self.assertEqual(pairs(parsers.parse_requirements(F / "requirements-dev.txt")),
                         {("pyyaml", "5.3"), ("flask", "1.0")})

    def test_demo_package_lock(self):
        deps = {d.name: d for d in parsers.parse_package_lock(
            Path(__file__).parent.parent / "examples/demo/package-lock.json")}
        self.assertTrue(deps["lodash"].direct)
        self.assertFalse(deps["qs"].direct)
        self.assertTrue(deps["minimist"].dev)


class SeverityTests(unittest.TestCase):
    def test_cvss_scores(self):
        self.assertEqual(cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)  # log4shell
        self.assertEqual(cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertEqual(cvss3_score("CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"), 5.9)
        self.assertIsNone(cvss3_score("lixo"))

    V3_CRIT = {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}

    def test_snyk_rule_score_band_wins_over_label(self):
        v = {"database_specific": {"severity": "MODERATE"}, "severity": [self.V3_CRIT]}
        self.assertEqual(assess(v), ("critical", 9.8, "CVSS 3.x"))

    def test_v4_uses_advisory_label(self):
        v = {"database_specific": {"severity": "HIGH"},
             "severity": [self.V3_CRIT, {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}
        self.assertEqual(assess(v), ("high", 9.8, "CVSS 4.0"))

    def test_label_only_and_nothing(self):
        self.assertEqual(assess({"database_specific": {"severity": "LOW"}}), ("low", None, "advisory"))
        self.assertEqual(assess({}), ("unknown", None, "—"))

    def test_snyk_bands(self):
        from vigia.severity import level_from_score
        self.assertEqual([level_from_score(x) for x in (0.0, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0)],
                         ["low", "low", "medium", "medium", "high", "high", "critical", "critical"])

    def test_threshold(self):
        self.assertTrue(passes("unknown", "low"))
        self.assertFalse(passes("unknown", "high"))
        self.assertFalse(passes("medium", "high"))


class ScannerTests(unittest.TestCase):
    def test_version_ordering(self):
        self.assertLess(version_key("1.0rc1"), version_key("1.0"))
        self.assertLess(version_key("1.0"), version_key("1.0.1"))
        self.assertLess(version_key("2.9"), version_key("2.10"))

    def test_recommend_smallest_newer(self):
        self.assertEqual(_recommend("2.2.0", ["1.11.23", "2.1.11", "2.2.4"]), "2.2.4")
        self.assertIsNone(_recommend("3.0", ["2.0"]))

    def test_dedupe_by_alias(self):
        groups = _dedupe([{"id": "PYSEC-1", "aliases": ["CVE-9"]},
                          {"id": "GHSA-x", "aliases": ["CVE-9"]},
                          {"id": "GHSA-y", "aliases": []}])
        self.assertEqual(sorted(len(g) for g in groups), [1, 2])


if __name__ == "__main__":
    unittest.main()
