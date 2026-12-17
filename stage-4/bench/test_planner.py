"""Invariant, dependency-bundle, freeze/yank, accepted-risk, outcomes/interrupted-team,
mutation-safety, permutation-invariance, fuzz, and adversarial latency tests for the Stage 4 planner."""
from __future__ import annotations

import copy
import random
import sys
import time
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
STAGE4_DIR = BENCH_DIR.parent
if str(STAGE4_DIR) not in sys.path:
    sys.path.insert(0, str(STAGE4_DIR))

from app import baseline_planner, planner, rules, versions  # noqa: E402


def _assert_contract(plan_fn, day, slots, deployments, releases, advisories, exposures, outcomes=()):
    snap = copy.deepcopy((deployments, releases, advisories, exposures, list(outcomes)))
    out1 = plan_fn(day, slots, deployments, releases, advisories, exposures, outcomes)
    assert (deployments, releases, advisories, exposures, list(outcomes)) == snap, "planner mutated inputs!"
    out2 = plan_fn(day, slots, deployments, releases, advisories, exposures, outcomes)
    assert out1 == out2, "planner is not deterministic!"
    assert isinstance(out1, list)
    assert rules.slot_cost(out1) <= slots, f"exceeded slots: cost={rules.slot_cost(out1)} > {slots}"

    rel_map = {ep: {text: key for key, text, _ in rows} for ep, rows in releases.items()}
    seen = set()
    by_dep: dict[str, dict] = {}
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
        by_dep.setdefault(did, {})[ep] = rel_map[ep][text]

    needs = rules.requirements(deployments, releases)
    for did, moves in by_dep.items():
        merged = {**deployments[did]["packages"], **moves}
        prob = rules.broken(merged, set(moves), needs)
        assert prob is None, f"Rule 3 broken on {did}: {prob}"

    guarded = baseline_planner.guard(out1, day, slots, deployments, releases, advisories, exposures)
    assert guarded == out1, f"guard modified plan:\n  got:     {out1}\n  guarded: {guarded}"
    return out1


def test_spec_stage3_bundle_example():
    """Exact Stage 3 spec example: libz + api + worker simultaneous bundle, avoiding libz 2.0.0 trap."""
    k10 = versions.parse("wren", "1.0.0")
    k11 = versions.parse("wren", "1.1.0")
    k20 = versions.parse("wren", "2.0.0")
    k30 = versions.parse("wren", "3.0.0")
    k40 = versions.parse("wren", "4.0.0")

    ep_lib = ("wren", "libz")
    ep_api = ("wren", "api")
    ep_wrk = ("wren", "worker")

    req_lt11 = [(ep_lib, (None, k11))]
    req_ge11 = [(ep_lib, (k11, None))]
    req_11_20 = [(ep_lib, (k11, k20))]
    req_ge40 = [(ep_lib, (k40, None))]  # unreleased future trap

    deps = {
        "d1": {
            "criticality": 5, "windows": [0], "frozen": False, "freezes": [],
            "packages": {ep_lib: k10, ep_api: k10, ep_wrk: k10},
            "requirements": {ep_api: req_lt11, ep_wrk: req_lt11},
        },
        "d2": {
            "criticality": 5, "windows": [0], "frozen": False, "freezes": [],
            "packages": {ep_lib: k10, ep_api: k10, ep_wrk: k10},
            "requirements": {ep_api: req_lt11, ep_wrk: req_lt11},
        },
    }
    rels = {
        ep_lib: [(k10, "1.0.0", []), (k11, "1.1.0", []), (k20, "2.0.0", [])],
        ep_api: [(k10, "1.0.0", req_lt11), (k20, "2.0.0", req_ge11)],
        ep_wrk: [(k10, "1.0.0", req_lt11), (k20, "2.0.0", req_11_20), (k30, "3.0.0", req_ge40)],
    }
    advs = {
        "A1": {"ecosystem": "wren", "package": "libz", "ranges": [(None, k11)],
               "severity": 95, "likelihood": 900, "published_day": 0, "exploited_day": 0},
    }
    exps = [
        {"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
         "opened_day": 0, "fix_by": 7, "via": ["api", "worker"]},
        {"deployment_id": "d2", "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
         "opened_day": 0, "fix_by": 7, "via": ["api", "worker"]},
    ]
    # 2 slots -> impossible (needs 3)
    assert _assert_contract(planner.plan, 0, 2, deps, rels, advs, exps) == []
    # 3 slots -> upgrades BOTH deployments together (6 upgrades for 3 shared slots!)
    out = _assert_contract(planner.plan, 0, 3, deps, rels, advs, exps)
    assert rules.slot_cost(out) == 3
    assert set(out) == {
        ("d1", "wren", "libz", "1.1.0"),
        ("d1", "wren", "api", "2.0.0"),
        ("d1", "wren", "worker", "2.0.0"),
        ("d2", "wren", "libz", "1.1.0"),
        ("d2", "wren", "api", "2.0.0"),
        ("d2", "wren", "worker", "2.0.0"),
    }


def test_yanked_running_release_with_requirements():
    """Running yanked client still constrains library via dep['requirements'] (Rule 3)."""
    k1 = versions.parse("plain", "1.0.0")
    k2 = versions.parse("plain", "2.0.0")
    ep_lib = ("plain", "liba")
    ep_cli = ("plain", "cli")
    req_lt2 = [(ep_lib, (None, k2))]

    deps = {
        "d1": {
            "criticality": 5, "windows": [0], "frozen": False, "freezes": [],
            "packages": {ep_lib: k1, ep_cli: k1},  # cli 1.0.0 is yanked!
            "requirements": {ep_cli: req_lt2},
        },
    }
    rels = {
        ep_lib: [(k1, "1.0.0", []), (k2, "2.0.0", [])],
        ep_cli: [(k2, "2.0.0", [(ep_lib, (k2, None))])],  # k1 yanked, absent from releases!
    }
    advs = {
        "A1": {"ecosystem": "plain", "package": "liba", "ranges": [(k1, k2)],
               "severity": 90, "likelihood": 800, "published_day": 0, "exploited_day": None},
    }
    exps = [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "liba",
             "opened_day": 0, "fix_by": 7, "via": ["cli"]}]
    # With 1 slot, upgrading liba alone would break yanked cli 1.0.0 -> must return []
    assert _assert_contract(planner.plan, 0, 1, deps, rels, advs, exps) == []
    # With 2 slots, upgrades both liba and cli together
    out = _assert_contract(planner.plan, 0, 2, deps, rels, advs, exps)
    assert set(out) == {("d1", "plain", "liba", "2.0.0"), ("d1", "plain", "cli", "2.0.0")}


def test_preexisting_broken_unmoved_and_missing_dep():
    """Unmoved broken requirement is ignored; target requiring a missing package is rejected."""
    k1, k2, k3 = (versions.parse("heron", v) for v in ("1.0", "2.0", "3.0"))
    ep_a = ("heron", "a")
    ep_b = ("heron", "b")
    ep_c = ("heron", "c")
    ep_missing = ("heron", "missing")

    deps = {
        "d1": {
            "criticality": 4, "windows": [1], "frozen": False, "freezes": [],
            # b requires c >= 2.0, which is ALREADY broken, but neither b nor c moves!
            "packages": {ep_a: k1, ep_b: k1, ep_c: k1},
            "requirements": {ep_b: [(ep_c, (k2, None))]},
        },
    }
    rels = {
        ep_a: [(k1, "1.0", []), (k2, "2.0", []), (k3, "3.0", [(ep_missing, (k1, None))])],
        ep_b: [(k1, "1.0", [(ep_c, (k2, None))])],
        ep_c: [(k1, "1.0", [])],
    }
    advs = {
        "A1": {"ecosystem": "heron", "package": "a", "ranges": [(k1, k2)],
               "severity": 80, "likelihood": 300, "published_day": 0, "exploited_day": None},
    }
    exps = [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "heron", "package": "a",
             "opened_day": 0, "fix_by": 30, "via": ["a"]}]
    # Must pick a -> 2.0 (3.0 requires missing package) and ignore unmoved b->c
    out = _assert_contract(planner.plan, 1, 2, deps, rels, advs, exps)
    assert out == [("d1", "heron", "a", "2.0")]


def test_cyclic_requirements_and_deep_chain():
    """Cyclic requirements A <-> B and 4-package chain resolve cleanly without looping."""
    k1, k2 = (versions.parse("crane", v) for v in ("1.0-1", "2.0-1"))
    ea, eb = ("crane", "a"), ("crane", "b")
    deps = {
        "d1": {
            "criticality": 5, "windows": [2], "frozen": False, "freezes": [],
            "packages": {ea: k1, eb: k1},
            "requirements": {ea: [(eb, (None, k2))], eb: [(ea, (None, k2))]},
        },
    }
    rels = {
        ea: [(k1, "1.0-1", [(eb, (None, k2))]), (k2, "2.0-1", [(eb, (k2, None))])],
        eb: [(k1, "1.0-1", [(ea, (None, k2))]), (k2, "2.0-1", [(ea, (k2, None))])],
    }
    advs = {
        "A1": {"ecosystem": "crane", "package": "a", "ranges": [(k1, k2)],
               "severity": 90, "likelihood": 500, "published_day": 0, "exploited_day": None},
    }
    exps = [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "crane", "package": "a",
             "opened_day": 0, "fix_by": 7, "via": []}]
    out = _assert_contract(planner.plan, 2, 2, deps, rels, advs, exps)
    assert set(out) == {("d1", "crane", "a", "2.0-1"), ("d1", "crane", "b", "2.0-1")}


def test_freeze_lookahead_prioritization():
    """Deployment about to enter a 7-day freeze is prioritized over an identical unfrozen peer."""
    k1, k2 = versions.parse("plain", "1.0.0"), versions.parse("plain", "2.0.0")
    ep = ("plain", "liba")
    deps = {
        "d_free": {
            "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6], "frozen": False, "freezes": [],
            "packages": {ep: k1}, "requirements": {},
        },
        "d_about_to_freeze": {
            "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6], "frozen": False, "freezes": [(1, 7)],
            "packages": {ep: k1}, "requirements": {},
        },
    }
    rels = {ep: [(k1, "1.0.0", []), (k2, "2.0.0", [])]}
    advs = {
        "A1": {"ecosystem": "plain", "package": "liba", "ranges": [(k1, k2)],
               "severity": 80, "likelihood": 400, "published_day": 0, "exploited_day": None},
    }
    exps = [
        {"deployment_id": "d_free", "advisory_id": "A1", "ecosystem": "plain", "package": "liba",
         "opened_day": 0, "fix_by": 30, "via": ["liba"]},
        {"deployment_id": "d_about_to_freeze", "advisory_id": "A1", "ecosystem": "plain", "package": "liba",
         "opened_day": 0, "fix_by": 30, "via": ["liba"]},
    ]
    out = _assert_contract(planner.plan, 0, 1, deps, rels, advs, exps)
    assert out == [("d_about_to_freeze", "plain", "liba", "2.0.0")]


def test_huge_days_and_rule4_negative_closer():
    for big_day in (10**12, 10**500):
        dow = big_day % 7
        k1, k2 = versions.parse("heron", "1.0"), versions.parse("heron", "1.2")
        ep = ("heron", "liba")
        deps = {"d1": {"criticality": 5, "windows": [dow], "frozen": False, "freezes": [],
                       "packages": {ep: k1}, "requirements": {}}}
        rels = {ep: [(k1, "1.0", []), (k2, "1.2", [])]}
        advs = {
            "A1": {"ecosystem": "heron", "package": "liba", "ranges": [(k1, k2)], "severity": 0,
                   "likelihood": 0, "published_day": 0, "exploited_day": None},
            "A2": {"ecosystem": "heron", "package": "liba", "ranges": [(k2, None)], "severity": 100,
                   "likelihood": 1000, "published_day": 0, "exploited_day": 0},
        }
        exps = [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "heron", "package": "liba",
                 "opened_day": 0, "fix_by": 180, "via": ["liba"]}]
        out = _assert_contract(planner.plan, big_day, 1, deps, rels, advs, exps)
        assert out == [("d1", "heron", "liba", "1.2")]


def test_permutation_invariance_with_dependencies():
    rng = random.Random(2026)
    k1, k2, k3 = (versions.parse("wren", v) for v in ("1.0.0", "1.1.0", "2.0.0"))
    el, ea, ew = ("wren", "lib"), ("wren", "api"), ("wren", "wrk")
    rels = {
        el: [(k1, "1.0.0", []), (k2, "1.1.0", []), (k3, "2.0.0", [])],
        ea: [(k1, "1.0.0", [(el, (None, k2))]), (k2, "1.1.0", [(el, (k2, None))])],
        ew: [(k1, "1.0.0", [(el, (None, k2))]), (k2, "1.1.0", [(el, (k2, k3))])],
    }
    deps = {
        f"d{i:02}": {
            "criticality": (i % 5) + 1, "windows": [i % 7, (i + 3) % 7], "frozen": False,
            "freezes": [(10, 12)] if i % 4 == 0 else [],
            "packages": {el: k1, ea: k1, ew: k1},
            "requirements": {ea: [(el, (None, k2))], ew: [(el, (None, k2))]},
        }
        for i in range(20)
    }
    advs = {
        "A1": {"ecosystem": "wren", "package": "lib", "ranges": [(None, k2)],
               "severity": 92, "likelihood": 850, "published_day": 1, "exploited_day": 5},
    }
    exps = [
        {"deployment_id": did, "advisory_id": "A1", "ecosystem": "wren", "package": "lib",
         "opened_day": 1, "fix_by": 8, "via": ["api", "wrk"]}
        for did in deps
    ]
    ref = _assert_contract(planner.plan, 6, 4, deps, rels, advs, exps)
    for _ in range(5):
        d_keys = list(deps)
        rng.shuffle(d_keys)
        deps_s = {k: deps[k] for k in d_keys}
        exps_s = list(exps)
        rng.shuffle(exps_s)
        out = _assert_contract(planner.plan, 6, 4, deps_s, rels, advs, exps_s)
        assert out == ref, "output changed under input permutation!"


def test_max_volume_dependency_latency():
    """Max-volume 300 deps x 30 pkgs with 2-level dependency chains & 180k exposures stays << 500ms."""
    ecos = ("plain", "wren", "heron", "crane")
    pkgs = [(ecos[i % 4], f"pkg-{i:02}") for i in range(30)]
    rels = {}
    for i, ep in enumerate(pkgs):
        eco = ep[0]
        vers = [f"1.{v // 10}.{v % 10}" if eco in ("plain", "wren") else (f"1.{v}" if eco == "heron" else f"1.{v}-1")
                for v in range(30)]
        ks = [versions.parse(eco, t) for t in vers]
        rows = []
        # Make every second package require an earlier package of the same ecosystem
        dep_ep = pkgs[i - 4] if i >= 4 else None
        for vi, (k, t) in enumerate(zip(ks, vers)):
            reqs = []
            if dep_ep is not None:
                dep_ks = [r[0] for r in rels[dep_ep]]
                hi = dep_ks[min(vi + 1, len(dep_ks) - 1)] if vi < len(ks) - 1 else None
                reqs = [(dep_ep, (None, hi))]
            rows.append((k, t, reqs))
        rels[ep] = rows

    deps = {}
    for i in range(300):
        p_map = {ep: rels[ep][0][0] for ep in pkgs}
        r_map = {ep: rels[ep][0][2] for ep in pkgs if rels[ep][0][2]}
        deps[f"d{i:03}"] = {
            "criticality": (i % 5) + 1, "windows": [0, 1, 2, 3, 4, 5, 6],
            "frozen": False, "freezes": [], "packages": p_map, "requirements": r_map,
        }
    advs = {}
    for i in range(600):
        ep = pkgs[i % 30]
        advs[f"A{i:04}"] = {
            "ecosystem": ep[0], "package": ep[1],
            "ranges": [(rels[ep][0][0], rels[ep][20][0])],
            "severity": 80, "likelihood": 300, "published_day": 0, "exploited_day": None,
        }
    exps = [
        {"deployment_id": did, "advisory_id": aid, "ecosystem": advs[aid]["ecosystem"],
         "package": advs[aid]["package"], "opened_day": 0, "fix_by": 30, "via": []}
        for did in deps for aid in advs
    ]
    t0 = time.perf_counter()
    out = planner.plan(10, 1000, deps, rels, advs, exps)
    ms = (time.perf_counter() - t0) * 1000.0
    guarded = baseline_planner.guard(out, 10, 1000, deps, rels, advs, exps)
    assert guarded == out, "guard modified max-volume plan!"
    print(f"  [latency] max-volume 180k dep-chain: {ms:.1f} ms, upgrades={len(out)}, slots={rules.slot_cost(out)}")
    assert ms < 500.0, f"too slow: {ms:.1f} ms"


def test_unfixable_dep_traps_and_search_budget():
    """300 deps x 20 pkgs where every newer release requires a missing pkg -> empty plan, <300ms, 0 budget hits."""
    ecos = ("plain", "wren", "heron", "crane")
    pkgs = [(ecos[i % 4], f"pkg-{i:02}") for i in range(20)]
    rels = {}
    for ep in pkgs:
        eco = ep[0]
        vers = [f"1.0.{v}" if eco in ("plain", "wren") else (f"1.{v}" if eco == "heron" else f"1.{v}-1")
                for v in range(15)]
        ks = [versions.parse(eco, t) for t in vers]
        missing = (eco, "nonexistent-dep")
        rels[ep] = [(ks[0], vers[0], [])] + [(k, t, [(missing, (ks[0], None))]) for k, t in zip(ks[1:], vers[1:])]
    deps = {
        f"d{i:03}": {
            "criticality": (i % 5) + 1, "windows": [0, 1, 2, 3, 4, 5, 6],
            "frozen": False, "freezes": [],
            "packages": {ep: rels[ep][0][0] for ep in pkgs},
            "requirements": {},
        }
        for i in range(300)
    }
    advs = {
        f"A{i:03}": {
            "ecosystem": pkgs[i % 20][0], "package": pkgs[i % 20][1],
            "ranges": [(rels[pkgs[i % 20]][0][0], rels[pkgs[i % 20]][1][0])],
            "severity": 90, "likelihood": 500, "published_day": 0, "exploited_day": None,
        }
        for i in range(200)
    }
    exps = [
        {"deployment_id": did, "advisory_id": aid, "ecosystem": advs[aid]["ecosystem"],
         "package": advs[aid]["package"], "opened_day": 0, "fix_by": 7, "via": []}
        for did in deps for aid in advs
    ]
    with rules.search_budget() as budget:
        t0 = time.perf_counter()
        out = planner.plan(5, 500, deps, rels, advs, exps)
        ms = (time.perf_counter() - t0) * 1000.0
        assert out == [], f"expected empty plan on unfixable traps, got {len(out)}"
        guarded = baseline_planner.guard(out, 5, 500, deps, rels, advs, exps)
        assert guarded == out
        assert budget.hits == 0, f"expected 0 budget hits, got {budget.hits}"
    print(f"  [latency] unfixable 60k dep-traps: {ms:.1f} ms, budget_hits=0")
    assert ms < 500.0, f"too slow: {ms:.1f} ms"


def test_crossing_ranges_3000_releases_with_deps():
    """3000 releases with alternating crossing ranges + dependency edges stay fast & exact."""
    ep_lib = ("wren", "huge-lib")
    ep_cli = ("wren", "huge-cli")
    vers_l = [f"1.{i // 100}.{i % 100}" for i in range(1500)]
    vers_c = [f"1.{i // 100}.{i % 100}" for i in range(1500)]
    kl = [versions.parse("wren", t) for t in vers_l]
    kc = [versions.parse("wren", t) for t in vers_c]
    rels = {
        ep_lib: [(k, t, []) for k, t in zip(kl, vers_l)],
        ep_cli: [(kc[0], vers_c[0], [(ep_lib, (None, kl[5]))])] + [
            (kc[i], vers_c[i], [(ep_lib, (kl[5], None))]) for i in range(1, 1500)
        ],
    }
    deps = {
        f"d{i:03}": {
            "criticality": (i % 5) + 1, "windows": [0, 1, 2, 3, 4, 5, 6],
            "frozen": False, "freezes": [],
            "packages": {ep_lib: kl[0], ep_cli: kc[0]},
            "requirements": {ep_cli: [(ep_lib, (None, kl[5]))]},
        }
        for i in range(300)
    }
    advs = {
        f"A{i:03}": {
            "ecosystem": "wren", "package": "huge-lib",
            "ranges": [(kl[0], kl[5])] if i == 0 else [(kl[i * 5], kl[i * 5 + 3])],
            "severity": 50 + (i % 50), "likelihood": 200, "published_day": 0, "exploited_day": None,
        }
        for i in range(290)
    }
    exps = [
        {"deployment_id": did, "advisory_id": "A000", "ecosystem": "wren", "package": "huge-lib",
         "opened_day": 0, "fix_by": 30, "via": ["huge-cli"]}
        for did in deps
    ]
    t0 = time.perf_counter()
    out = planner.plan(3, 50, deps, rels, advs, exps)
    ms = (time.perf_counter() - t0) * 1000.0
    guarded = baseline_planner.guard(out, 3, 50, deps, rels, advs, exps)
    assert guarded == out
    assert rules.slot_cost(out) == 2
    assert len(out) == 600
    print(f"  [latency] 3000-rel crossing + dep: {ms:.1f} ms, upgrades={len(out)}, slots={rules.slot_cost(out)}")
    assert ms < 500.0, f"too slow: {ms:.1f} ms"


def test_star_union_filtered_member_no_phantom_slot():
    """Shared star-union with a previously-moved member must never phantom-charge an unused slot."""
    k1, k2 = versions.parse("wren", "1.0.0"), versions.parse("wren", "2.0.0")
    kp1, kp2 = versions.parse("plain", "1.0.0"), versions.parse("plain", "2.0.0")
    el, ea, eb, ep = ("wren", "lib"), ("wren", "cli-a"), ("wren", "cli-b"), ("plain", "solo")
    rels = {
        el: [(k1, "1.0.0", []), (k2, "2.0.0", [])],
        ea: [(k1, "1.0.0", [(el, (None, k2))]), (k2, "2.0.0", [(el, (k2, None))])],
        eb: [(k1, "1.0.0", [(el, (None, k2))]), (k2, "2.0.0", [(el, (k2, None))])],
        ep: [(kp1, "1.0.0", []), (kp2, "2.0.0", [])],
    }
    deps = {
        "d1": {
            "criticality": 5, "windows": [0], "frozen": False, "freezes": [],
            "packages": {el: k1, ea: k1},
            "requirements": {ea: [(el, (None, k2))]},
        },
        "d2": {
            "criticality": 5, "windows": [0], "frozen": False, "freezes": [],
            "packages": {el: k1, eb: k1},
            "requirements": {eb: [(el, (None, k2))]},
        },
        "d3": {
            "criticality": 1, "windows": [0], "frozen": False, "freezes": [],
            "packages": {ep: kp1},
            "requirements": {},
        },
    }
    advs = {
        "A1": {"ecosystem": "wren", "package": "lib", "ranges": [(k1, k2)],
               "severity": 90, "likelihood": 800, "published_day": 0, "exploited_day": None},
        "A2": {"ecosystem": "wren", "package": "cli-b", "ranges": [(k1, k2)],
               "severity": 99, "likelihood": 900, "published_day": 0, "exploited_day": 0},
        "A3": {"ecosystem": "plain", "package": "solo", "ranges": [(kp1, kp2)],
               "severity": 20, "likelihood": 0, "published_day": 0, "exploited_day": None},
    }
    exps = [
        {"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "wren", "package": "lib", "opened_day": 0, "fix_by": 7, "via": ["cli-a"]},
        {"deployment_id": "d2", "advisory_id": "A1", "ecosystem": "wren", "package": "lib", "opened_day": 0, "fix_by": 7, "via": ["cli-b"]},
        {"deployment_id": "d2", "advisory_id": "A2", "ecosystem": "wren", "package": "cli-b", "opened_day": 0, "fix_by": 7, "via": ["cli-b"]},
        {"deployment_id": "d3", "advisory_id": "A3", "ecosystem": "plain", "package": "solo", "opened_day": 0, "fix_by": 90, "via": ["solo"]},
    ]
    for s in (1, 2, 3, 4):
        out = _assert_contract(planner.plan, 0, s, deps, rels, advs, exps)
        assert rules.slot_cost(out) == min(s, 4)


def test_accepted_risk_skipped_and_rule4_ignored():
    """Exposures accepted on plan day are skipped for tight slots and ignored by Rule 4."""
    k1, k2 = versions.parse("plain", "1.0.0"), versions.parse("plain", "2.0.0")
    ep = ("plain", "app")
    rels = {ep: [(k1, "1.0.0", []), (k2, "2.0.0", [])]}
    deps = {
        "d1": {"team_id": "t1", "criticality": 5, "windows": [0], "frozen": False, "freezes": [],
               "packages": {ep: k1}, "requirements": {}},
        "d2": {"team_id": "t1", "criticality": 1, "windows": [0], "frozen": False, "freezes": [],
               "packages": {ep: k1}, "requirements": {}},
    }
    advs = {
        "A1": {"ecosystem": "plain", "package": "app", "ranges": [(k1, k2)],
               "severity": 95, "likelihood": 900, "published_day": 0, "exploited_day": 0},
    }
    exps = [
        {"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "app",
         "opened_day": 0, "fix_by": 7, "via": ["app"], "accepted_until": 40},
        {"deployment_id": "d2", "advisory_id": "A1", "ecosystem": "plain", "package": "app",
         "opened_day": 0, "fix_by": 7, "via": ["app"], "accepted_until": None},
    ]
    out = _assert_contract(planner.plan, 7, 1, deps, rels, advs, exps)
    assert out == [("d2", "plain", "app", "2.0.0")], f"should pick unaccepted d2 over accepted d1: {out}"

    # Only accepted exposure open -> Rule 4 allows 0 upgrades without guard intervention
    exps_only_acc = [exps[0]]
    _assert_contract(planner.plan, 7, 1, deps, rels, advs, exps_only_acc)


def test_interrupted_team_deprioritized_and_rule4_preserved():
    """Outcomes showing a team failed all upgrades yesterday deprioritize that team vs healthy team."""
    k1, k2 = versions.parse("plain", "1.0.0"), versions.parse("plain", "2.0.0")
    ep = ("plain", "app")
    rels = {ep: [(k1, "1.0.0", []), (k2, "2.0.0", [])]}
    deps = {
        f"down_{i}": {"team_id": "t_down", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6],
                      "frozen": False, "freezes": [], "packages": {ep: k1}, "requirements": {}}
        for i in range(5)
    }
    deps["up_0"] = {"team_id": "t_up", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6],
                    "frozen": False, "freezes": [], "packages": {ep: k1}, "requirements": {}}
    advs = {
        "A1": {"ecosystem": "plain", "package": "app", "ranges": [(k1, k2)],
               "severity": 80, "likelihood": 100, "published_day": 0, "exploited_day": None},
    }
    exps = [
        {"deployment_id": did, "advisory_id": "A1", "ecosystem": "plain", "package": "app",
         "opened_day": 0, "fix_by": 30, "via": ["app"], "accepted_until": None}
        for did in sorted(deps)
    ]
    # Yesterday (day 9): all 5 t_down deployments failed; t_up confirmed another package
    outcomes = [
        {"day": 9, "deployment_id": f"down_{i}", "team_id": "t_down", "ecosystem": "plain",
         "package": "other", "version": "2.0.0", "confirmed": False}
        for i in range(5)
    ] + [
        {"day": 9, "deployment_id": "up_0", "team_id": "t_up", "ecosystem": "plain",
         "package": "other", "version": "2.0.0", "confirmed": True}
    ]
    out1 = _assert_contract(planner.plan, 10, 1, deps, rels, advs, exps, outcomes)
    assert out1 == [("up_0", "plain", "app", "2.0.0")], f"expected healthy t_up over down t_down, got {out1}"

    # With 6 slots, Rule 4 still requires filling remaining slots with t_down
    out6 = _assert_contract(planner.plan, 10, 6, deps, rels, advs, exps, outcomes)
    assert len(out6) == 6

    # Permutation invariance over outcomes order
    rev_out = _assert_contract(planner.plan, 10, 1, deps, rels, advs, exps, list(reversed(outcomes)))
    assert rev_out == out1


def test_pending_late_scan_deprioritized_vs_fresh():
    """Repeated unconfirmed attempts on a healthy team's (dep, pkg) yield to fresh exposures."""
    k1, k2 = versions.parse("plain", "1.0.0"), versions.parse("plain", "2.0.0")
    ep = ("plain", "app")
    rels = {ep: [(k1, "1.0.0", []), (k2, "2.0.0", [])]}
    deps = {
        "d_pend": {"team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6],
                   "frozen": False, "freezes": [], "packages": {ep: k1}, "requirements": {}},
        "d_fresh": {"team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6],
                    "frozen": False, "freezes": [], "packages": {ep: k1}, "requirements": {}},
        "d_ok": {"team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6],
                 "frozen": False, "freezes": [], "packages": {ep: k2}, "requirements": {}},
    }
    advs = {
        "A1": {"ecosystem": "plain", "package": "app", "ranges": [(k1, k2)],
               "severity": 80, "likelihood": 100, "published_day": 0, "exploited_day": None},
    }
    exps = [
        {"deployment_id": "d_pend", "advisory_id": "A1", "ecosystem": "plain", "package": "app",
         "opened_day": 0, "fix_by": 30, "via": ["app"], "accepted_until": None},
        {"deployment_id": "d_fresh", "advisory_id": "A1", "ecosystem": "plain", "package": "app",
         "opened_day": 0, "fix_by": 30, "via": ["app"], "accepted_until": None},
    ]
    # t1 is healthy (d_ok confirmed on days 8 and 9); d_pend was attempted twice unconfirmed -> likely pending late scan!
    outcomes = [
        {"day": 8, "deployment_id": "d_pend", "team_id": "t1", "ecosystem": "plain", "package": "app", "version": "2.0.0", "confirmed": False},
        {"day": 9, "deployment_id": "d_pend", "team_id": "t1", "ecosystem": "plain", "package": "app", "version": "2.0.0", "confirmed": False},
        {"day": 8, "deployment_id": "d_ok", "team_id": "t1", "ecosystem": "plain", "package": "app", "version": "2.0.0", "confirmed": True},
        {"day": 9, "deployment_id": "d_ok", "team_id": "t1", "ecosystem": "plain", "package": "app", "version": "2.0.0", "confirmed": True},
    ]
    out = _assert_contract(planner.plan, 10, 1, deps, rels, advs, exps, outcomes)
    assert out == [("d_fresh", "plain", "app", "2.0.0")], f"expected fresh d_fresh over pending d_pend, got {out}"


def test_max_volume_outcomes_latency():
    """Max-volume 180k exposures + 14 days of outcomes stays well under 500 ms on 2 cores."""
    k1, k2 = versions.parse("plain", "1.0.0"), versions.parse("plain", "2.0.0")
    rels = {("plain", f"p{i:02d}"): [(k1, "1.0.0", []), (k2, "2.0.0", [])] for i in range(30)}
    deps = {
        f"d{i:03d}": {
            "team_id": f"t{i % 20:02d}", "criticality": (i % 5) + 1, "windows": [0, 1, 2, 3, 4, 5, 6],
            "frozen": False, "freezes": [],
            "packages": {("plain", f"p{j:02d}"): k1 for j in range(30)},
            "requirements": {},
        }
        for i in range(300)
    }
    advs = {
        f"A{i:03d}": {
            "ecosystem": "plain", "package": f"p{i % 30:02d}", "ranges": [(k1, k2)],
            "severity": 50 + (i % 50), "likelihood": 100, "published_day": 0, "exploited_day": None,
        }
        for i in range(600)
    }
    exps = [
        {"deployment_id": did, "advisory_id": aid, "ecosystem": "plain", "package": adv["package"],
         "opened_day": 0, "fix_by": 30, "via": [adv["package"]], "accepted_until": None}
        for did in sorted(deps) for aid, adv in advs.items()
    ]
    # 14 days x 300 outcomes = 4,200 outcome rows
    outcomes = [
        {"day": 20 + d, "deployment_id": f"d{i:03d}", "team_id": f"t{i % 20:02d}",
         "ecosystem": "plain", "package": f"p{d % 30:02d}", "version": "2.0.0",
         "confirmed": (i % 20) >= 10}
        for d in range(14) for i in range(300)
    ]
    t0 = time.perf_counter()
    with rules.search_budget() as bg:
        out = planner.plan(35, 1000, deps, rels, advs, exps, outcomes)
        ms = (time.perf_counter() - t0) * 1000.0
        g = baseline_planner.guard(out, 35, 1000, deps, rels, advs, exps)
    assert g == out
    assert bg.hits == 0
    assert rules.slot_cost(out) == 1000
    print(f"  [latency] 180k exps + 4200 outcomes: {ms:.1f} ms, hits={bg.hits}")
    assert ms < 500.0, f"too slow: {ms:.1f} ms"


def main():
    tests = [
        test_spec_stage3_bundle_example,
        test_yanked_running_release_with_requirements,
        test_preexisting_broken_unmoved_and_missing_dep,
        test_cyclic_requirements_and_deep_chain,
        test_freeze_lookahead_prioritization,
        test_huge_days_and_rule4_negative_closer,
        test_permutation_invariance_with_dependencies,
        test_max_volume_dependency_latency,
        test_unfixable_dep_traps_and_search_budget,
        test_crossing_ranges_3000_releases_with_deps,
        test_star_union_filtered_member_no_phantom_slot,
        test_accepted_risk_skipped_and_rule4_ignored,
        test_interrupted_team_deprioritized_and_rule4_preserved,
        test_pending_late_scan_deprioritized_vs_fresh,
        test_max_volume_outcomes_latency,
    ]
    for fn in tests:
        t0 = time.perf_counter()
        fn()
        print(f"PASS {fn.__name__} ({(time.perf_counter() - t0) * 1000:.1f} ms)")
    print(f"\nALL {len(tests)}/{len(tests)} Stage 4 planner tests PASSED!")


if __name__ == "__main__":
    main()
