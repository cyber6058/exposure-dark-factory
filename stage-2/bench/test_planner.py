"""Invariant, ecosystem, freeze/yank, mutation-safety, permutation-invariance,
fuzz, and adversarial latency tests for the Stage 2 planner."""
from __future__ import annotations

import copy
import random
import sys
import time
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
STAGE2_DIR = BENCH_DIR.parent
if str(STAGE2_DIR) not in sys.path:
    sys.path.insert(0, str(STAGE2_DIR))

from app import baseline_planner, planner, versions  # noqa: E402


def _slot_cost(upgrades: list[tuple[str, str, str, str]]) -> int:
    shared = {(eco, pkg, versions.parse(eco, text)) for _, eco, pkg, text in upgrades if eco != "plain"}
    return len(shared) + sum(1 for _, eco, _, _ in upgrades if eco == "plain")


def _assert_contract(plan_fn, day, slots, deployments, releases, advisories, exposures):
    snap = copy.deepcopy((deployments, releases, advisories, exposures))
    out1 = plan_fn(day, slots, deployments, releases, advisories, exposures)
    assert (deployments, releases, advisories, exposures) == snap, "planner mutated inputs!"
    out2 = plan_fn(day, slots, deployments, releases, advisories, exposures)
    assert out1 == out2, "planner is not deterministic!"
    assert isinstance(out1, list)
    assert _slot_cost(out1) <= slots, f"exceeded slots: cost={_slot_cost(out1)} > {slots}"

    rel_map = {ep: {text: key for key, text in rows} for ep, rows in releases.items()}
    seen = set()
    for item in out1:
        assert isinstance(item, tuple) and len(item) == 4
        did, eco, pkg, text = item
        assert all(isinstance(x, str) for x in item)
        ep = (eco, pkg)
        assert (did, ep) not in seen, f"duplicate upgrade {(did, ep)}"
        seen.add((did, ep))
        dep = deployments[did]
        assert not dep["frozen"], f"upgraded frozen deployment {did}"
        assert day % 7 in dep["windows"], f"upgraded outside window {did}"
        assert ep in dep["packages"], f"deployment {did} does not run {ep}"
        assert text in rel_map.get(ep, {}), f"target {text} not in active releases of {ep}"
        assert rel_map[ep][text] > dep["packages"][ep], f"target {text} not newer than installed"

    guarded = baseline_planner.guard(out1, day, slots, deployments, releases, advisories, exposures)
    assert guarded == out1, f"guard modified plan:\n  got:     {out1}\n  guarded: {guarded}"
    return out1


def test_zero_slots_and_frozen():
    k1 = versions.parse("heron", "1.0")
    k2 = versions.parse("heron", "2.0")
    deps = {
        "d1": {"criticality": 5, "windows": [0], "frozen": False, "packages": {("heron", "liba"): k1}},
        "d2": {"criticality": 5, "windows": [0], "frozen": True, "packages": {("heron", "liba"): k1}},
    }
    rels = {("heron", "liba"): [(k1, "1.0"), (k2, "2.0")]}
    advs = {"A1": {"ecosystem": "heron", "package": "liba", "ranges": [(k1, k2)],
                   "severity": 95, "likelihood": 900, "published_day": 0, "exploited_day": 0}}
    exps = [
        {"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "heron", "package": "liba", "opened_day": 0, "fix_by": 7},
        {"deployment_id": "d2", "advisory_id": "A1", "ecosystem": "heron", "package": "liba", "opened_day": 0, "fix_by": 7},
    ]
    assert _assert_contract(planner.plan, 0, 0, deps, rels, advs, exps) == []
    out = _assert_contract(planner.plan, 0, 5, deps, rels, advs, exps)
    assert out == [("d1", "heron", "liba", "2.0")]


def test_slot_sharing_and_free_piggyback():
    """One slot upgrades exposed AND stale unexposed deployments of a shared ecosystem package."""
    k1, k2, k3 = (versions.parse("wren", v) for v in ("1.0.0", "1.5.0+b1", "2.0.0+b9"))
    kp1, kp2 = (versions.parse("plain", v) for v in ("1.0.0", "2.0.0"))
    deps = {
        "d1": {"criticality": 4, "windows": [0], "frozen": False, "packages": {("wren", "libz"): k1, ("plain", "libz"): kp1}},
        "d2": {"criticality": 4, "windows": [0], "frozen": False, "packages": {("wren", "libz"): k1}},
        "d3": {"criticality": 4, "windows": [0], "frozen": False, "packages": {("wren", "libz"): k2}},
    }
    rels = {
        ("wren", "libz"): [(k1, "1.0.0"), (k2, "1.5.0+b1"), (k3, "2.0.0+b9")],
        ("plain", "libz"): [(kp1, "1.0.0"), (kp2, "2.0.0")],
    }
    advs = {
        "A1": {"ecosystem": "wren", "package": "libz", "ranges": [(k1, k2)],
               "severity": 80, "likelihood": 200, "published_day": 0, "exploited_day": None},
        "A2": {"ecosystem": "plain", "package": "libz", "ranges": [(kp1, kp2)],
               "severity": 60, "likelihood": 100, "published_day": 0, "exploited_day": None},
    }
    exps = [
        {"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "wren", "package": "libz", "opened_day": 0, "fix_by": 30},
        {"deployment_id": "d2", "advisory_id": "A1", "ecosystem": "wren", "package": "libz", "opened_day": 0, "fix_by": 30},
        {"deployment_id": "d1", "advisory_id": "A2", "ecosystem": "plain", "package": "libz", "opened_day": 0, "fix_by": 90},
    ]
    out = _assert_contract(planner.plan, 0, 1, deps, rels, advs, exps)
    # 1 slot on wren/libz -> 2.0.0+b9 upgrades d1, d2, AND free-piggybacks unexposed stale d3!
    assert _slot_cost(out) == 1
    assert set(out) == {
        ("d1", "wren", "libz", "2.0.0+b9"),
        ("d2", "wren", "libz", "2.0.0+b9"),
        ("d3", "wren", "libz", "2.0.0+b9"),
    }


def test_yanked_installed_and_yanked_target():
    """Deployment runs a yanked version (absent from active releases); planner jumps cleanly to non-yanked fix."""
    k1 = versions.parse("crane", "1.0-1")
    k_yanked = versions.parse("crane", "1.1-1")  # installed, but yanked (absent from releases!)
    k2 = versions.parse("crane", "1.2-1")
    deps = {
        "d1": {"criticality": 5, "windows": [2], "frozen": False, "packages": {("crane", "liba"): k_yanked}},
    }
    rels = {("crane", "liba"): [(k1, "1.0-1"), (k2, "1.2-1")]}  # k_yanked excluded!
    advs = {
        "A1": {"ecosystem": "crane", "package": "liba", "ranges": [(k1, k2)],
               "severity": 90, "likelihood": 500, "published_day": 0, "exploited_day": None},
    }
    exps = [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "crane", "package": "liba", "opened_day": 0, "fix_by": 7}]
    out = _assert_contract(planner.plan, 2, 1, deps, rels, advs, exps)
    assert out == [("d1", "crane", "liba", "1.2-1")]


def test_no_fixable_blocks_proactive_and_piggyback():
    """When no advisory has a bounded fix, never proactively upgrade unexposed stale packages."""
    k1, k2 = versions.parse("heron", "1.0"), versions.parse("heron", "2.0")
    deps = {
        "d1": {"criticality": 5, "windows": [0], "frozen": False, "packages": {("heron", "liba"): k1}},
    }
    rels = {("heron", "liba"): [(k1, "1.0"), (k2, "2.0")]}
    advs = {
        "A1": {"ecosystem": "heron", "package": "libb", "ranges": [(k1, None)],
               "severity": 90, "likelihood": 500, "published_day": 0, "exploited_day": None},
    }
    out = _assert_contract(planner.plan, 0, 10, deps, rels, advs, [])
    assert out == []


def test_rule4_severity_zero_and_net_negative_closer():
    k1, k2 = versions.parse("plain", "1.0.0"), versions.parse("plain", "2.0.0")
    deps = {"d1": {"criticality": 1, "windows": [0], "frozen": False, "packages": {("plain", "liba"): k1}}}
    rels = {("plain", "liba"): [(k1, "1.0.0"), (k2, "2.0.0")]}
    advs = {
        "A1": {"ecosystem": "plain", "package": "liba", "ranges": [(k1, k2)], "severity": 0,
               "likelihood": 0, "published_day": 0, "exploited_day": None},
        "A2": {"ecosystem": "plain", "package": "liba", "ranges": [(k2, None)], "severity": 100,
               "likelihood": 1000, "published_day": 0, "exploited_day": 0},
    }
    exps = [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "liba", "opened_day": 0, "fix_by": 180}]
    out = _assert_contract(planner.plan, 0, 1, deps, rels, advs, exps)
    assert out == [("d1", "plain", "liba", "2.0.0")]


def test_same_package_name_across_ecosystems():
    kw1, kw2 = versions.parse("wren", "1.0.0"), versions.parse("wren", "2.0.0")
    kc1, kc2 = versions.parse("crane", "1.0-1"), versions.parse("crane", "2.0-1")
    deps = {
        "d1": {"criticality": 5, "windows": [1], "frozen": False,
               "packages": {("wren", "libz"): kw1, ("crane", "libz"): kc1}},
    }
    rels = {
        ("wren", "libz"): [(kw1, "1.0.0"), (kw2, "2.0.0")],
        ("crane", "libz"): [(kc1, "1.0-1"), (kc2, "2.0-1")],
    }
    advs = {
        "A1": {"ecosystem": "wren", "package": "libz", "ranges": [(kw1, kw2)],
               "severity": 90, "likelihood": 500, "published_day": 0, "exploited_day": None},
        "A2": {"ecosystem": "crane", "package": "libz", "ranges": [(kc1, kc2)],
               "severity": 80, "likelihood": 400, "published_day": 0, "exploited_day": None},
    }
    exps = [
        {"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "wren", "package": "libz", "opened_day": 0, "fix_by": 7},
        {"deployment_id": "d1", "advisory_id": "A2", "ecosystem": "crane", "package": "libz", "opened_day": 0, "fix_by": 30},
    ]
    out = _assert_contract(planner.plan, 1, 2, deps, rels, advs, exps)
    assert set(out) == {("d1", "wren", "libz", "2.0.0"), ("d1", "crane", "libz", "2.0-1")}


def test_huge_integer_days():
    for big_day in (10**12, 10**500):
        dow = big_day % 7
        k1, k2 = versions.parse("heron", "1.0"), versions.parse("heron", "1.2")
        deps = {"d1": {"criticality": 5, "windows": [dow], "frozen": False, "packages": {("heron", "liba"): k1}}}
        rels = {("heron", "liba"): [(k1, "1.0"), (k2, "1.2")]}
        advs = {
            "A1": {"ecosystem": "heron", "package": "liba", "ranges": [(k1, k2)], "severity": 92,
                   "likelihood": 800, "published_day": 0, "exploited_day": None},
        }
        exps = [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "heron", "package": "liba",
                 "opened_day": 0, "fix_by": 7}]
        out = _assert_contract(planner.plan, big_day, 5, deps, rels, advs, exps)
        assert out == [("d1", "heron", "liba", "1.2")]


def _make_eco_vers(eco: str, count: int) -> list[tuple[tuple, str]]:
    if eco == "plain":
        texts = [f"1.{i // 100}.{i % 100}" for i in range(count)]
    elif eco == "wren":
        texts = [f"1.{i // 100}.{i % 100}+b{i % 5}" for i in range(count)]
    elif eco == "heron":
        texts = [f"1.{i // 100}.{i % 100}" for i in range(count)]
    else:
        texts = [f"1.{i // 100}-{i % 100 + 1}" for i in range(count)]
    rows = [(versions.parse(eco, t), t) for t in texts]
    rows.sort(key=lambda x: x[0])
    return rows


def test_randomized_fuzz_and_permutation_invariance():
    """Fuzz 60 multi-ecosystem snapshots (with freezes, yanked installed versions, crossing ranges)
    and verify strict contract compliance + exact permutation invariance."""
    rng = random.Random(202612172)
    ecos = ("plain", "wren", "heron", "crane")
    for trial in range(60):
        day = rng.randint(0, 200)
        slots = rng.choice([0, 1, 2, 4, 10, 50, 1000])
        n_pkgs = rng.randint(2, 8)
        eps = [(ecos[i % 4], f"p{i // 2}") for i in range(n_pkgs)]
        all_rels = {}
        active_rels = {}
        for ep in eps:
            full = _make_eco_vers(ep[0], rng.randint(1, 10))
            all_rels[ep] = full
            # Randomly yank up to 2 releases (keeping active_rels sorted)
            active_rels[ep] = [row for row in full if rng.random() > 0.15]
        deps = {}
        for i in range(rng.randint(2, 16)):
            did = f"d{i:02}"
            w = sorted(rng.sample(range(7), rng.randint(1, 7)))
            dpkgs = {}
            for ep in eps:
                if rng.random() < 0.65:
                    # May install a yanked release!
                    dpkgs[ep] = rng.choice(all_rels[ep])[0]
            deps[did] = {
                "criticality": rng.randint(1, 5),
                "windows": w,
                "frozen": rng.random() < 0.15,
                "packages": dpkgs,
            }
        advs = {}
        for i in range(rng.randint(0, 22)):
            aid = f"A{i:02}"
            ep = rng.choice(eps)
            full = all_rels[ep]
            ranges = []
            for _ in range(rng.randint(1, 3)):
                i0 = rng.randrange(len(full))
                lo = None if rng.random() < 0.25 else full[i0][0]
                if rng.random() < 0.25:
                    hi = None
                elif i0 + 1 < len(full):
                    hi = full[rng.randrange(i0 + 1, len(full))][0]
                else:
                    hi = None
                ranges.append((lo, hi))
            pub = rng.randint(0, day)
            exp = rng.randint(pub, day) if rng.random() < 0.25 else None
            advs[aid] = {
                "ecosystem": ep[0], "package": ep[1], "ranges": ranges,
                "severity": rng.choice([0, 20, 55, 80, 95, 100]),
                "likelihood": rng.choice([0, 100, 500, 1000]),
                "published_day": pub, "exploited_day": exp,
            }
        exps = []
        for did, dep in deps.items():
            for ep, cur in dep["packages"].items():
                for aid, adv in advs.items():
                    if (adv["ecosystem"], adv["package"]) == ep and baseline_planner.contains(adv["ranges"], cur):
                        opened = adv["published_day"]
                        exps.append({
                            "deployment_id": did, "advisory_id": aid,
                            "ecosystem": ep[0], "package": ep[1],
                            "opened_day": opened, "fix_by": planner._fix_by(opened, adv["severity"]),
                        })
        out_orig = _assert_contract(planner.plan, day, slots, deps, active_rels, advs, exps)
        dep_keys = list(deps)
        adv_keys = list(advs)
        rng.shuffle(dep_keys)
        rng.shuffle(adv_keys)
        deps_shuf = {k: deps[k] for k in dep_keys}
        advs_shuf = {k: advs[k] for k in adv_keys}
        exps_shuf = list(exps)
        rng.shuffle(exps_shuf)
        out_shuf = planner.plan(day, slots, deps_shuf, active_rels, advs_shuf, exps_shuf)
        assert out_shuf == out_orig, f"order-dependent plan on trial {trial}"


def test_adversarial_latency_grid():
    """Verify crossing-range, 3,000-release, unavailable-gap, and 180k-exposure cases stay far below 1 s."""
    cases = []
    # Crossing ranges (plain & heron, same & distinct installed versions)
    for eco in ("plain", "heron"):
        for distinct in (False, True):
            rels_list = _make_eco_vers(eco, 301)
            ep = (eco, "libx")
            rels = {ep: rels_list}
            deps = {
                f"d{i:03}": {"criticality": (i % 5) + 1, "windows": list(range(7)), "frozen": False,
                             "packages": {ep: rels_list[i if distinct else 0][0]}}
                for i in range(300)
            }
            advs = {}
            for i in range(300):
                k_lo, k_mid = rels_list[0][0], rels_list[i + 1][0]
                advs[f"A{i:03}a"] = {"ecosystem": eco, "package": "libx", "ranges": [(k_lo, k_mid)],
                                     "severity": 70 + (i % 25), "likelihood": 300, "published_day": 0, "exploited_day": None}
                advs[f"A{i:03}b"] = {"ecosystem": eco, "package": "libx", "ranges": [(k_mid, None)],
                                     "severity": 60 + (i % 30), "likelihood": 200, "published_day": 0, "exploited_day": None}
            exps = [
                {"deployment_id": did, "advisory_id": aid, "ecosystem": eco, "package": "libx", "opened_day": 0, "fix_by": 30}
                for did, dep in deps.items()
                for aid, adv in advs.items()
                if baseline_planner.contains(adv["ranges"], dep["packages"][ep])
            ]
            cases.append((f"crossing_{eco}_{'dist' if distinct else 'same'}", 10, 50, deps, rels, advs, exps))

    # 3,000 releases × 300 distinct installed × 600 10-range advisories
    for eco in ("plain", "crane"):
        rels_list = _make_eco_vers(eco, 3000)
        ep = (eco, "biglib")
        rels = {ep: rels_list}
        deps = {
            f"d{i:03}": {"criticality": (i % 5) + 1, "windows": list(range(7)), "frozen": False,
                         "packages": {ep: rels_list[i * 5][0]}}
            for i in range(300)
        }
        advs = {
            f"M{i:04}": {
                "ecosystem": eco, "package": "biglib",
                "ranges": [
                    (rels_list[(i * 3 + r * 250) % 2900][0],
                     rels_list[min(2999, ((i * 3 + r * 250) % 2900) + 120)][0])
                    for r in range(10)
                ],
                "severity": 50 + (i % 50), "likelihood": 400, "published_day": 0, "exploited_day": None,
            }
            for i in range(600)
        }
        exps = [
            {"deployment_id": did, "advisory_id": aid, "ecosystem": eco, "package": "biglib", "opened_day": 0, "fix_by": 30}
            for did, dep in deps.items()
            for aid, adv in advs.items()
            if baseline_planner.contains(adv["ranges"], dep["packages"][ep])
        ]
        cases.append((f"3000rel_{eco}_s1000", 10, 1000, deps, rels, advs, exps))

    # 180k mixed-ecosystem safe latest
    pkgs = [(("plain", "wren", "heron", "crane")[i % 4], f"pkg-{i:02}") for i in range(30)]
    rels_180k = {ep: _make_eco_vers(ep[0], 30) for ep in pkgs}
    deps_180k = {
        f"d{i:03}": {"criticality": (i % 5) + 1, "windows": list(range(7)), "frozen": False,
                     "packages": {ep: rels_180k[ep][0][0] for ep in pkgs}}
        for i in range(300)
    }
    advs_180k = {
        f"S{i:04}": {"ecosystem": pkgs[i % 30][0], "package": pkgs[i % 30][1],
                     "ranges": [(rels_180k[pkgs[i % 30]][0][0], rels_180k[pkgs[i % 30]][20][0])],
                     "severity": 80, "likelihood": 300, "published_day": 0, "exploited_day": None}
        for i in range(600)
    }
    exps_180k = [
        {"deployment_id": did, "advisory_id": aid, "ecosystem": advs_180k[aid]["ecosystem"],
         "package": advs_180k[aid]["package"], "opened_day": 0, "fix_by": 30}
        for did in deps_180k for aid in advs_180k
    ]
    cases.append(("180k_mixed_safe", 10, 1000, deps_180k, rels_180k, advs_180k, exps_180k))

    worst_ms = 0.0
    for name, day, sl, deps, rels, advs, exps in cases:
        t0 = time.perf_counter()
        out = planner.plan(day, sl, deps, rels, advs, exps)
        ms = (time.perf_counter() - t0) * 1000.0
        worst_ms = max(worst_ms, ms)
        guarded = baseline_planner.guard(out, day, sl, deps, rels, advs, exps)
        assert guarded == out, f"guard mismatch on {name}"
        assert ms < 400.0, f"{name} took {ms:.1f}ms"
        print(f"    {name:24s}: exps={len(exps):6d}, upgs={len(out):4d}, plan={ms:6.2f}ms")
    print(f"  Adversarial grid worst plan: {worst_ms:.2f}ms")


def main() -> None:
    tests = [
        test_zero_slots_and_frozen,
        test_slot_sharing_and_free_piggyback,
        test_yanked_installed_and_yanked_target,
        test_no_fixable_blocks_proactive_and_piggyback,
        test_rule4_severity_zero_and_net_negative_closer,
        test_same_package_name_across_ecosystems,
        test_huge_integer_days,
        test_randomized_fuzz_and_permutation_invariance,
        test_adversarial_latency_grid,
    ]
    for fn in tests:
        fn()
        print(f"PASS {fn.__name__}")
    print(f"All {len(tests)} Stage 2 planner contract & stress tests passed.")


if __name__ == "__main__":
    main()
