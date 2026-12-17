"""Invariant, edge-case, mutation-safety, large-day, fuzz, and determinism tests
for Stage 1 planner."""
from __future__ import annotations

import copy
import random
import sys
import time
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
STAGE1_DIR = BENCH_DIR.parent
if str(STAGE1_DIR) not in sys.path:
    sys.path.insert(0, str(STAGE1_DIR))
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

from app import baseline_planner, planner  # noqa: E402


def _assert_contract(plan_fn, day, slots, deployments, releases, advisories, exposures):
    snap = copy.deepcopy((deployments, releases, advisories, exposures))
    out1 = plan_fn(day, slots, deployments, releases, advisories, exposures)
    assert (deployments, releases, advisories, exposures) == snap, "planner mutated inputs!"
    out2 = plan_fn(day, slots, deployments, releases, advisories, exposures)
    assert out1 == out2, "planner is not deterministic!"
    assert isinstance(out1, list)
    assert len(out1) <= slots
    seen = set()
    for item in out1:
        assert isinstance(item, tuple) and len(item) == 3
        did, pkg, ver = item
        assert isinstance(did, str) and isinstance(pkg, str)
        assert type(ver) is tuple and len(ver) == 3 and all(type(x) is int for x in ver)
        assert (did, pkg) not in seen, f"duplicate upgrade {(did, pkg)}"
        seen.add((did, pkg))
        dep = deployments[did]
        assert day % 7 in dep["windows"]
        assert pkg in dep["packages"]
        assert ver > dep["packages"][pkg]
        assert ver in releases[pkg]
    guarded = baseline_planner.guard(out1, day, slots, deployments, releases, advisories, exposures)
    assert guarded == out1, f"guard modified plan:\n  got:     {out1}\n  guarded: {guarded}"
    return out1


def test_zero_slots():
    deps = {"d1": {"criticality": 5, "windows": [0], "packages": {"liba": (1, 0, 0)}}}
    rels = {"liba": [(1, 0, 0), (1, 1, 0)]}
    advs = {"A1": {"package": "liba", "ranges": [((1, 0, 0), (1, 1, 0))], "severity": 95,
                   "likelihood": 900, "published_day": 0, "exploited_day": 0}}
    exps = [{"deployment_id": "d1", "advisory_id": "A1", "opened_day": 0, "fix_by": 7}]
    out = _assert_contract(planner.plan, 0, 0, deps, rels, advs, exps)
    assert out == []


def test_outside_window_and_empty_packages():
    deps = {
        "d1": {"criticality": 5, "windows": [1, 2], "packages": {"liba": (1, 0, 0)}},
        "d2": {"criticality": 5, "windows": [0], "packages": {}},
    }
    rels = {"liba": [(1, 0, 0), (1, 1, 0)]}
    advs = {"A1": {"package": "liba", "ranges": [(None, (1, 1, 0))], "severity": 90,
                   "likelihood": 500, "published_day": 0, "exploited_day": None}}
    exps = [{"deployment_id": "d1", "advisory_id": "A1", "opened_day": 0, "fix_by": 7}]
    out = _assert_contract(planner.plan, 0, 10, deps, rels, advs, exps)
    assert out == []


def test_regression_avoids_vulnerable_latest():
    deps = {"d1": {"criticality": 5, "windows": [0], "packages": {"liba": (1, 0, 0)}}}
    rels = {"liba": [(1, 0, 0), (1, 5, 0), (2, 0, 0)]}
    advs = {
        "A1": {"package": "liba", "ranges": [((1, 0, 0), (1, 5, 0))], "severity": 80,
               "likelihood": 100, "published_day": 0, "exploited_day": None},
        "A2": {"package": "liba", "ranges": [((2, 0, 0), None)], "severity": 95,
               "likelihood": 900, "published_day": 0, "exploited_day": 0},
    }
    exps = [{"deployment_id": "d1", "advisory_id": "A1", "opened_day": 0, "fix_by": 30}]
    out = _assert_contract(planner.plan, 0, 1, deps, rels, advs, exps)
    assert out == [("d1", "liba", (1, 5, 0))]


def test_rule4_severity_zero_and_net_negative_closer():
    deps = {"d1": {"criticality": 1, "windows": [0], "packages": {"liba": (1, 0, 0)}}}
    rels = {"liba": [(1, 0, 0), (2, 0, 0)]}
    advs = {
        "A1": {"package": "liba", "ranges": [((1, 0, 0), (2, 0, 0))], "severity": 0,
               "likelihood": 0, "published_day": 0, "exploited_day": None},
        "A2": {"package": "liba", "ranges": [((2, 0, 0), None)], "severity": 100,
               "likelihood": 1000, "published_day": 0, "exploited_day": 0},
    }
    exps = [{"deployment_id": "d1", "advisory_id": "A1", "opened_day": 0, "fix_by": 180}]
    out = _assert_contract(planner.plan, 0, 1, deps, rels, advs, exps)
    assert out == [("d1", "liba", (2, 0, 0))]


def test_unreleased_advisory_and_multi_ranges():
    deps = {"d1": {"criticality": 4, "windows": [3], "packages": {"liba": (1, 0, 0)}}}
    rels = {"liba": [(1, 0, 0), (1, 1, 0), (1, 2, 0), (1, 3, 0), (1, 4, 0)], "libb": []}
    advs = {
        "A1": {"package": "liba",
               "ranges": [((1, 0, 0), (1, 1, 0)), ((1, 2, 0), (1, 3, 0))],
               "severity": 80, "likelihood": 200, "published_day": 1, "exploited_day": None},
        "A2": {"package": "liba",
               "ranges": [((1, 1, 0), (1, 2, 0)), ((1, 3, 0), (1, 4, 0))],
               "severity": 85, "likelihood": 200, "published_day": 1, "exploited_day": None},
        "A3": {"package": "libb", "ranges": [(None, None)], "severity": 99,
               "likelihood": 900, "published_day": 1, "exploited_day": 1},
    }
    exps = [{"deployment_id": "d1", "advisory_id": "A1", "opened_day": 1, "fix_by": 31}]
    out = _assert_contract(planner.plan, 3, 5, deps, rels, advs, exps)
    assert out == [("d1", "liba", (1, 4, 0))]


def test_proactive_never_opens_exposure():
    deps = {"d1": {"criticality": 5, "windows": [0], "packages": {"liba": (1, 0, 0)}}}
    rels = {"liba": [(1, 0, 0), (1, 1, 0)]}
    advs = {"A1": {"package": "liba", "ranges": [((1, 1, 0), None)], "severity": 90,
                   "likelihood": 500, "published_day": 0, "exploited_day": None}}
    out = _assert_contract(planner.plan, 0, 5, deps, rels, advs, [])
    assert out == []


def test_huge_integer_days():
    """Verify arbitrary-precision Python days (e.g. 10**12 and 10**500) never overflow."""
    for big_day in (10**12, 10**500):
        dow = big_day % 7
        deps = {"d1": {"criticality": 5, "windows": [dow], "packages": {"liba": (1, 0, 0)}}}
        rels = {"liba": [(1, 0, 0), (1, 1, 0), (1, 2, 0)]}
        advs = {
            "A1": {"package": "liba", "ranges": [((1, 0, 0), (1, 1, 0))], "severity": 92,
                   "likelihood": 800, "published_day": 0, "exploited_day": None},
            "A2": {"package": "liba", "ranges": [((1, 0, 0), (1, 2, 0))], "severity": 75,
                   "likelihood": 500, "published_day": big_day - 2, "exploited_day": None},
        }
        exps = [
            {"deployment_id": "d1", "advisory_id": "A1", "opened_day": 0, "fix_by": 7},
            {"deployment_id": "d1", "advisory_id": "A2", "opened_day": big_day - 2, "fix_by": big_day + 28},
        ]
        out = _assert_contract(planner.plan, big_day, 5, deps, rels, advs, exps)
        assert out == [("d1", "liba", (1, 2, 0))]


def test_randomized_adversarial_fuzz():
    """Fuzz 50 randomized multi-range, regression, pending-fix, and edge-case snapshots."""
    rng = random.Random(20261217)
    for trial in range(50):
        day = rng.randint(0, 200)
        slots = rng.choice([0, 1, 2, 5, 15, 50, 1000])
        n_pkgs = rng.randint(1, 8)
        pkgs = [f"p{i}" for i in range(n_pkgs)]
        rels = {}
        for p in pkgs:
            k = rng.randint(0, 10)
            rels[p] = [(1, 0, j) for j in range(k)]
        deps = {}
        for i in range(rng.randint(1, 15)):
            did = f"d{i:02}"
            w = sorted(rng.sample(range(7), rng.randint(1, 7)))
            dpkgs = {}
            for p in pkgs:
                if rels[p] and rng.random() < 0.6:
                    dpkgs[p] = rng.choice(rels[p])
            deps[did] = {"criticality": rng.randint(1, 5), "windows": w, "packages": dpkgs}
        advs = {}
        for i in range(rng.randint(0, 20)):
            aid = f"A{i:02}"
            p = rng.choice(pkgs)
            vers = rels[p]
            ranges = []
            for _ in range(rng.randint(1, 4)):
                if not vers or rng.random() < 0.2:
                    lo = None if rng.random() < 0.5 else (1, 0, rng.randint(0, 5))
                    hi = None if rng.random() < 0.5 else (1, 0, rng.randint(6, 12))
                else:
                    i0 = rng.randrange(len(vers))
                    lo = None if rng.random() < 0.2 else vers[i0]
                    if rng.random() < 0.2:
                        hi = None
                    elif rng.random() < 0.25:
                        hi = (1, 0, len(vers) + rng.randint(0, 2))  # pending
                    elif i0 + 1 < len(vers):
                        hi = vers[rng.randrange(i0 + 1, len(vers))]
                    else:
                        hi = (1, 0, len(vers))
                if lo is not None and hi is not None and lo >= hi:
                    hi = (lo[0], lo[1], lo[2] + 1)
                ranges.append((lo, hi))
            pub = rng.randint(0, day)
            exp = rng.randint(pub, day) if rng.random() < 0.2 else None
            advs[aid] = {
                "package": p,
                "ranges": ranges,
                "severity": rng.choice([0, 15, 50, 75, 95, 100]),
                "likelihood": rng.choice([0, 50, 500, 1000]),
                "published_day": pub,
                "exploited_day": exp,
            }
        exps = []
        for did, dep in deps.items():
            for p, v in dep["packages"].items():
                for aid, adv in advs.items():
                    if adv["package"] == p and baseline_planner.contains(adv["ranges"], v):
                        opened = adv["published_day"]
                        exps.append({
                            "deployment_id": did,
                            "advisory_id": aid,
                            "opened_day": opened,
                            "fix_by": planner._fix_by(opened, adv["severity"]),
                        })
        out_orig = _assert_contract(planner.plan, day, slots, deps, rels, advs, exps)
        # Verify permutation invariance (independent of dict/list insertion order)
        dep_keys = list(deps)
        adv_keys = list(advs)
        rng.shuffle(dep_keys)
        rng.shuffle(adv_keys)
        deps_shuf = {k: deps[k] for k in dep_keys}
        advs_shuf = {k: advs[k] for k in adv_keys}
        exps_shuf = list(exps)
        rng.shuffle(exps_shuf)
        out_shuf = planner.plan(day, slots, deps_shuf, rels, advs_shuf, exps_shuf)
        assert out_shuf == out_orig, f"order-dependent plan on trial {trial}"


def test_180k_worst_case_latency():
    """Verify worst-case 180,000 simultaneous exposures stays far below 1 s."""
    pkgs = [f"pkg-{i:03}" for i in range(100)]
    rels = {p: [(1, 0, j) for j in range(30)] for p in pkgs}
    deps = {
        f"d{i:03}": {
            "criticality": (i % 5) + 1,
            "windows": [0, 1, 2, 3, 4, 5, 6],
            "packages": {pkgs[j]: (1, 0, 0) for j in range(30)},
        }
        for i in range(300)
    }
    # Case 1: all fixable (safe latest)
    advs1 = {
        f"A{i:04}": {
            "package": pkgs[i % 30],
            "ranges": [((1, 0, 0), (1, 0, 20))],
            "severity": 80,
            "likelihood": 300,
            "published_day": 0,
            "exploited_day": None,
        }
        for i in range(600)
    }
    exps1 = [
        {"deployment_id": did, "advisory_id": aid, "opened_day": 0, "fix_by": 30}
        for did in deps
        for aid in advs1
    ]
    t0 = time.perf_counter()
    out1 = planner.plan(10, 1000, deps, rels, advs1, exps1)
    ms1 = (time.perf_counter() - t0) * 1000.0
    assert baseline_planner.guard(out1, 10, 1000, deps, rels, advs1, exps1) == out1
    assert ms1 < 500.0, f"180k safe-latest took {ms1:.1f}ms"

    # Case 2: unfixed advisory on every package + 20 staggered fixes (newest_dom path)
    advs2 = {
        f"A{i:04}": {
            "package": pkgs[i % 30],
            "ranges": [((1, 0, 0), None if i < 30 else (1, 0, 5 + (i % 20)))],
            "severity": 80,
            "likelihood": 300,
            "published_day": 0,
            "exploited_day": None,
        }
        for i in range(600)
    }
    t0 = time.perf_counter()
    out2 = planner.plan(10, 1000, deps, rels, advs2, exps1)
    ms2 = (time.perf_counter() - t0) * 1000.0
    assert baseline_planner.guard(out2, 10, 1000, deps, rels, advs2, exps1) == out2
    assert ms2 < 500.0, f"180k newest-dom took {ms2:.1f}ms"
    print(f"  180k stress: safe-latest={ms1:.1f}ms, unfixed+staggered={ms2:.1f}ms")


def main() -> None:
    tests = [
        test_zero_slots,
        test_outside_window_and_empty_packages,
        test_regression_avoids_vulnerable_latest,
        test_rule4_severity_zero_and_net_negative_closer,
        test_unreleased_advisory_and_multi_ranges,
        test_proactive_never_opens_exposure,
        test_huge_integer_days,
        test_randomized_adversarial_fuzz,
        test_180k_worst_case_latency,
    ]
    for fn in tests:
        fn()
        print(f"PASS {fn.__name__}")
    print(f"All {len(tests)} planner contract & stress tests passed.")


if __name__ == "__main__":
    main()
