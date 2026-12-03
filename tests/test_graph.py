import unittest
from pathlib import Path
from unittest import mock

from vigia import npm_registry, parsers
from vigia.graph import roots_without_parents, shortest_paths
from vigia.parsers import Dependency
from vigia.scanner import Finding, Remediation, ScanResult, upgrade_plan

DEMO = Path(__file__).parent.parent / "examples/demo"


class GraphTests(unittest.TestCase):
    def test_shortest_path(self):
        edges = {"root": ["a", "b"], "a": ["c"], "b": ["c", "d"], "d": ["e"]}
        p = shortest_paths(edges, ["root"])
        self.assertEqual(p["c"], ["root", "a"])
        self.assertEqual(p["e"], ["root", "b", "d"])

    def test_roots_without_parents(self):
        self.assertEqual(roots_without_parents(["a", "b", "c"], {"a": ["b"]}), ["a", "c"])

    def test_npm_lock_via(self):
        deps = {(d.name, d.version): d for d in parsers.parse_package_lock(DEMO / "package-lock.json")}
        self.assertEqual(deps[("qs", "6.7.0")].via, ("express@4.17.1",))
        self.assertEqual(deps[("ms", "2.1.1")].via, ("express@4.17.1", "send@0.17.1"))
        self.assertEqual(deps[("express", "4.17.1")].via, ())
        self.assertTrue(deps[("express", "4.17.1")].direct)

    def test_via_not_part_of_identity(self):
        a = Dependency("qs", "1.0.0", "npm", "x", via=("a@1",))
        self.assertEqual(a, Dependency("qs", "1.0.0", "npm", "x", via=("b@2",)))


class RangeFloorTests(unittest.TestCase):
    def test_floors(self):
        f = npm_registry.range_floor
        self.assertEqual(f("^6.7.0"), "6.7.0")
        self.assertEqual(f(">=2.0.0 <3"), "2.0.0")
        self.assertEqual(f("^1.0.0 || ^2.0.0"), "1.0.0")
        self.assertEqual(f("<2"), "0.0.0")
        self.assertIsNone(f("npm:other@1"))
        self.assertIsNone(f("github:user/repo"))


FAKE_REGISTRY = {
    "express": {"versions": {
        "4.17.1": {"dependencies": {"qs": "6.7.0"}, "deprecated": False},
        "4.17.2": {"dependencies": {"qs": "6.9.6"}, "deprecated": False},
        "4.18.0": {"dependencies": {"qs": "6.10.3"}, "deprecated": False},
        "4.19.0-beta": {"dependencies": {"qs": "6.20.0"}, "deprecated": False},
        "5.0.0": {"dependencies": {"qs": "^6.14.0"}, "deprecated": False},
    }},
}


class ParentUpgradeTests(unittest.TestCase):
    def setUp(self):
        npm_registry._mem.clear()
        p = mock.patch.object(npm_registry, "packument", side_effect=lambda n, *a: FAKE_REGISTRY.get(n))
        p.start()
        self.addCleanup(p.stop)

    def test_smallest_parent_version_that_fixes(self):
        self.assertEqual(npm_registry.parent_upgrade(("express@4.17.1",), "qs", "6.10.3"),
                         ("express", "4.17.1", "4.18.0"))

    def test_skips_prerelease_and_can_cross_major(self):
        self.assertEqual(npm_registry.parent_upgrade(("express@4.17.1",), "qs", "6.14.0"),
                         ("express", "4.17.1", "5.0.0"))

    def test_none_when_unfixable(self):
        self.assertIsNone(npm_registry.parent_upgrade(("express@4.17.1",), "qs", "7.0.0"))


class PlanTests(unittest.TestCase):
    def test_plan_merges_transitives_into_direct(self):
        express = Dependency("express", "4.17.1", "npm", "package-lock.json", direct=True)
        qs = Dependency("qs", "6.7.0", "npm", "package-lock.json", direct=False, via=("express@4.17.1",))

        def fnd(dep, i, fix, sev="high"):
            return Finding(dep, i, [], "x", sev, None, [fix], fix, "u")

        findings = [fnd(express, "E1", "4.17.3"), fnd(qs, "Q1", "6.10.3"), fnd(qs, "Q2", "6.16.0", "medium")]
        r = ScanResult(Path("."), [], [express, qs], findings, [], [], [])
        r.parent_fixes = {qs: ("express", "4.17.1", "4.18.0", ("Q1",), 2)}
        plan, left = upgrade_plan(r)
        self.assertEqual(len(plan), 1)
        self.assertEqual((plan[0].package, plan[0].target), ("express", "4.18.0"))
        self.assertEqual({f.id for f in plan[0].findings}, {"E1", "Q1"})
        self.assertEqual([(l.dep.name, [f.id for f in l.fixes]) for l in left], [("qs", ["Q2"])])
        self.assertIsInstance(left[0], Remediation)


if __name__ == "__main__":
    unittest.main()
