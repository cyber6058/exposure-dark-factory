"""Compare the exact repair search with enumeration on small dependency graphs."""
import itertools
import random
import unittest

from app.baseline_planner import plan, guard
from app.rules import broken, closing_set


class TestRules(unittest.TestCase):
    def test_search(self):
        rng = random.Random(82314)
        pkgs = [("wren", p) for p in "abcd"]
        running = dict.fromkeys(pkgs, 1)
        for _ in range(500):
            needs = {(p, k): [(q, rng.choice([(None, 2), (2, 3), (3, None)]))
                              for q in pkgs if q != p and rng.random() < .35]
                     for p in pkgs for k in (1, 2, 3)}
            releases = {p: [(v, str(v), needs[p, v]) for v in (2, 3)] for p in pkgs}
            paid = {(p, 2) for p in pkgs if rng.random() < .5}
            slots = rng.randrange(5)
            moved = {pkgs[-1]} if rng.random() < .2 else set()
            sizes = []
            for values in itertools.product((2, 3), *[(1, 2, 3)] * 3):
                changes = {p: v for p, v in zip(pkgs, values) if v != 1}
                if moved.intersection(changes) or len(changes.items() - paid) > slots:
                    continue
                if not broken(running | changes, moved.union(changes), needs):
                    sizes.append(len(changes))
            result = closing_set(running, moved, needs, releases, pkgs[0], [2, 3], slots,
                                 paid, fewest=True)
            self.assertEqual(len(result) if result else None, min(sizes, default=None))

    def test_bundle(self):
        a, b, c = pkgs = [("wren", p) for p in "abc"]
        deps = {did: dict(packages=dict.fromkeys(pkgs, 1), criticality=1, frozen=False,
                          windows=[0]) for did in ("x", "y")}
        releases = {a: [(1,"1",[]), (2,"2",[]), (3,"3",[])],
                    b: [(1,"1",[(a,(None,2))]), (2,"2",[(a,(2,None))])],
                    c: [(1,"1",[(a,(None,2))]), (2,"2",[(a,(2,3))])]}
        adv = {"A": dict(ecosystem="wren", package="a", ranges=[(None,2)],
                         severity=98, exploited_day=None)}
        exp = [dict(deployment_id=d, advisory_id="A", fix_by=7) for d in deps]
        args = deps, releases, adv, exp
        self.assertEqual(plan(0, 2, *args), [])
        result = plan(0, 3, *args)
        self.assertEqual(len(result), 6)
        self.assertEqual(result, guard(result, 0, 3, *args))
        self.assertEqual(guard([("x","wren","a","3")], 0, 2, *args), [])
        self.assertEqual(len(guard([], 0, 4, *args)), 6)
