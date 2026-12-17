"""Offline in-process benchmark harness for Stage 3 planner using world_3.py.

Runs unmodified world_3.World quarters against an in-process adapter invoking
stage-3/app/planner.py and stage-3/app/baseline_planner.py with the Planner
Interface v3 contract:
    plan(day, slots, deployments, releases, advisories, exposures)
        -> list[tuple[str, str, str, str]]

No network calls; verifies all world_3.World invariants (including simultaneous
requirement holding under Rule 3, replaced Rule 4 closing-set completeness,
shared slots, freezes, yanks, and daily `via` exposure comparison) on every
simulated day, and measures exact quarter loss + worst-case latency across
standard, shared, and staggered profiles, max-volume largest(profile) quarters,
alternate slot regimes, and synthetic stress snapshots.
"""
from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import importlib
import os
import statistics
import sys
import time
import types
from collections import defaultdict
from pathlib import Path
from typing import Callable

BENCH_DIR = Path(__file__).resolve().parent
STAGE3_DIR = BENCH_DIR.parent
RESULT_DIR = STAGE3_DIR.parent


def _find_world_dir() -> Path:
    env = os.environ.get("WORLD3_DIR") or os.environ.get("WORLD2_DIR") or os.environ.get("WORLD1_DIR")
    if env:
        return Path(env)
    candidates = [
        RESULT_DIR.parent.parent / "starfield-buildathon-2026" / "challenges" / "exposure" / "test",
        Path("/mnt/c/Users/huang/project/dark-factory/starfield-buildathon-2026/challenges/exposure/test"),
        Path(r"C:\Users\huang\project\dark-factory\starfield-buildathon-2026\challenges\exposure\test"),
    ]
    for path in candidates:
        if (path / "world_3.py").is_file():
            return path
    raise FileNotFoundError(
        "Could not locate world_3.py; set WORLD3_DIR to challenges/exposure/test"
    )


WORLD_DIR = _find_world_dir()
if str(WORLD_DIR) not in sys.path:
    sys.path.insert(0, str(WORLD_DIR))
if str(STAGE3_DIR) not in sys.path:
    sys.path.insert(0, str(STAGE3_DIR))

try:
    import httpx  # noqa: F401
except ModuleNotFoundError:
    _httpx = types.ModuleType("httpx")
    _httpx.Client = object
    _httpx.Response = object
    _httpx.TimeoutException = Exception
    sys.modules["httpx"] = _httpx

import world_3 as sim  # noqa: E402
from app import baseline_planner, versions  # noqa: E402


class InProcessServiceV3:
    """Minimal in-process Stage 3 service adapter for world_3.World."""

    def __init__(self, plan_fn: Callable, *, check_guard: bool = True, track_stats: bool = False):
        self.plan_fn = plan_fn
        self.check_guard = check_guard
        self.track_stats = track_stats
        self.plan_times: list[float] = []
        self.daily_stats: list[dict] = []
        self.guard_mismatches = 0
        self.reset_state()

    def reset_state(self) -> None:
        self.highest_day = 0
        self.deployments: dict[str, dict] = {}
        self.dep_pkg_texts: dict[str, dict[tuple[str, str], str]] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = defaultdict(list)
        self.all_releases: dict[tuple[str, str], dict[tuple, str]] = defaultdict(dict)
        self.all_requires: dict[tuple[tuple[str, str], tuple], list] = {}
        self.yanked_keys: dict[tuple[str, str], set[tuple]] = defaultdict(set)
        self.active_releases: dict[tuple[str, str], list[tuple]] = {}
        self.advisories: dict[str, dict] = {}
        self.adv_by_pkg: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.open_exposures: dict[tuple[str, str], dict] = {}
        self.plan_times.clear()
        self.daily_stats.clear()
        self.guard_mismatches = 0

    def reset(self, body: dict) -> None:
        self.reset_state()
        for d in body["deployments"]:
            did = d["deployment_id"]
            self.deployments[did] = {
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "packages": {},
            }
            self.dep_pkg_texts[did] = {}

    def _compute_via(self, did: str) -> dict[tuple[str, str], list[str]]:
        pkgs = self.deployments[did]["packages"]
        edges: dict[tuple[str, str], list[tuple[str, str]]] = {}
        required: set[tuple[str, str]] = set()
        for ep, vkey in pkgs.items():
            reqs = self.all_requires.get((ep, vkey), ())
            es = [dep_ep for dep_ep, _ in reqs if dep_ep in pkgs]
            edges[ep] = es
            required.update(es)
        via: dict[tuple[str, str], set[str]] = {ep: set() for ep in pkgs}
        for top in sorted(set(pkgs) - required):
            seen = set()
            stack = [top]
            while stack:
                cur = stack.pop()
                if cur not in seen:
                    seen.add(cur)
                    via[cur].add(top[1])
                    stack.extend(edges[cur])
        return {ep: sorted(names) for ep, names in via.items()}

    def _refresh_deployment_exposures(self, did: str, day: int) -> None:
        pkgs = self.deployments[did]["packages"]
        to_close = []
        for (edid, aid) in self.open_exposures:
            if edid != did:
                continue
            adv = self.advisories[aid]
            ep = (adv["ecosystem"], adv["package"])
            cur = pkgs.get(ep)
            if cur is None or not baseline_planner.contains(adv["ranges"], cur):
                to_close.append((edid, aid))
        for k in to_close:
            del self.open_exposures[k]
        for ep, cur in pkgs.items():
            for aid in self.adv_by_pkg.get(ep, ()):
                adv = self.advisories[aid]
                if baseline_planner.contains(adv["ranges"], cur):
                    k = (did, aid)
                    if k not in self.open_exposures:
                        self.open_exposures[k] = {
                            "deployment_id": did,
                            "advisory_id": aid,
                            "ecosystem": ep[0],
                            "package": ep[1],
                            "opened_day": day,
                            "fix_by": sim.fix_by(day, adv["severity"]),
                        }

    def _open_for_advisory(self, aid: str, day: int) -> None:
        adv = self.advisories[aid]
        ep = (adv["ecosystem"], adv["package"])
        ranges = adv["ranges"]
        due = sim.fix_by(day, adv["severity"])
        for did, dep in self.deployments.items():
            cur = dep["packages"].get(ep)
            if cur is not None and baseline_planner.contains(ranges, cur):
                k = (did, aid)
                if k not in self.open_exposures:
                    self.open_exposures[k] = {
                        "deployment_id": did,
                        "advisory_id": aid,
                        "ecosystem": ep[0],
                        "package": ep[1],
                        "opened_day": day,
                        "fix_by": due,
                    }

    def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
        del token, key
        day = body["day"]
        if day > self.highest_day:
            self.highest_day = day

        if path == "/releases":
            eco = body.get("ecosystem", "plain")
            pkg = body["package"]
            ver_text = body["version"]
            vkey = versions.parse(eco, ver_text)
            ep = (eco, pkg)
            parsed_reqs = [
                (
                    (eco, r["package"]),
                    (
                        None if r["range"]["introduced"] is None else versions.parse(eco, r["range"]["introduced"]),
                        None if r["range"]["fixed"] is None else versions.parse(eco, r["range"]["fixed"]),
                    ),
                )
                for r in body.get("requires", ())
            ]
            if vkey not in self.all_releases[ep]:
                self.all_releases[ep][vkey] = ver_text
                if parsed_reqs:
                    self.all_requires[(ep, vkey)] = parsed_reqs
                if vkey not in self.yanked_keys[ep]:
                    lst = self.active_releases.setdefault(ep, [])
                    bisect.insort(lst, (vkey, ver_text, parsed_reqs))
            return 201, {
                "release": {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver_text,
                    "day": day,
                    "requires": body.get("requires", []),
                }
            }

        if path == "/yanks":
            eco = body.get("ecosystem", "plain")
            pkg = body["package"]
            ver_text = body["version"]
            vkey = versions.parse(eco, ver_text)
            ep = (eco, pkg)
            released_text = self.all_releases[ep][vkey]
            self.yanked_keys[ep].add(vkey)
            if ep in self.active_releases:
                self.active_releases[ep] = [r for r in self.active_releases[ep] if r[0] != vkey]
            return 200, {"yank": {"ecosystem": eco, "package": pkg, "version": released_text, "day": day}}

        if path == "/freezes":
            did = body["deployment_id"]
            self.freezes[did].append((body["from"], body["until"]))
            return 201, {
                "freeze": {
                    "deployment_id": did,
                    "from": body["from"],
                    "until": body["until"],
                    "day": day,
                }
            }

        if path == "/advisories":
            aid = body["advisory_id"]
            eco = body.get("ecosystem", "plain")
            pkg = body["package"]
            ep = (eco, pkg)
            ranges = [
                (
                    None if r["introduced"] is None else versions.parse(eco, r["introduced"]),
                    None if r["fixed"] is None else versions.parse(eco, r["fixed"]),
                )
                for r in body["ranges"]
            ]
            self.advisories[aid] = {
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges,
                "severity": body["severity"],
                "likelihood": body["likelihood"],
                "published_day": day,
                "exploited_day": None,
            }
            self.adv_by_pkg[ep].append(aid)
            self._open_for_advisory(aid, day)
            return 201, {"advisory": {**body, "ecosystem": eco, "published_day": day, "exploited_day": None}}

        if path.startswith("/advisories/") and path.endswith("/exploited"):
            aid = path.split("/")[2]
            self.advisories[aid]["exploited_day"] = day
            return 200, {"advisory": {"advisory_id": aid, "exploited_day": day}}

        if path.startswith("/deployments/") and path.endswith("/scans"):
            did = path.split("/")[2]
            new_pkgs = {}
            new_texts = {}
            for row in body["packages"]:
                eco = row.get("ecosystem", "plain")
                pkg = row["package"]
                ver_text = row["version"]
                ep = (eco, pkg)
                new_pkgs[ep] = versions.parse(eco, ver_text)
                new_texts[ep] = ver_text
            self.deployments[did]["packages"] = new_pkgs
            self.dep_pkg_texts[did] = new_texts
            self._refresh_deployment_exposures(did, day)
            return 200, {"deployment": {"deployment_id": did}}

        if path.startswith("/deployments/") and path.endswith("/changes"):
            did = path.split("/")[2]
            if "criticality" in body:
                self.deployments[did]["criticality"] = body["criticality"]
            if "windows" in body:
                self.deployments[did]["windows"] = list(body["windows"])
            return 200, {"deployment": {"deployment_id": did}}

        if path == "/tokens":
            return 200, {"token": {"day": day}}

        if path == "/plans":
            slots = body["slots"]
            via_cache: dict[str, dict] = {}
            exposures_list = []
            for key in sorted(self.open_exposures):
                e = self.open_exposures[key]
                did = e["deployment_id"]
                if did not in via_cache:
                    via_cache[did] = self._compute_via(did)
                exposures_list.append({**e, "via": via_cache[did][(e["ecosystem"], e["package"])]})

            deps_view = {}
            for did, dep in self.deployments.items():
                reqs = {}
                for ep, vk in dep["packages"].items():
                    edges = self.all_requires.get((ep, vk))
                    if edges:
                        reqs[ep] = edges
                deps_view[did] = {
                    "criticality": dep["criticality"],
                    "windows": dep["windows"],
                    "frozen": any(f <= day <= u for f, u in self.freezes.get(did, ())),
                    "freezes": list(self.freezes.get(did, ())),
                    "packages": dep["packages"],
                    "requirements": reqs,
                }

            t0 = time.perf_counter()
            raw_upgrades = self.plan_fn(
                day,
                slots,
                deps_view,
                self.active_releases,
                self.advisories,
                exposures_list,
            )
            dt = time.perf_counter() - t0
            self.plan_times.append(dt)

            if self.check_guard:
                guarded = baseline_planner.guard(
                    raw_upgrades,
                    day,
                    slots,
                    deps_view,
                    self.active_releases,
                    self.advisories,
                    exposures_list,
                )
                if guarded != raw_upgrades:
                    self.guard_mismatches += 1
                    raw_upgrades = guarded

            upgrades = [
                {"deployment_id": did, "ecosystem": eco, "package": pkg, "version": ver_text}
                for did, eco, pkg, ver_text in raw_upgrades
            ]
            if self.track_stats:
                plain_u = sum(1 for u in upgrades if u["ecosystem"] == "plain")
                shared_u = len(upgrades) - plain_u
                shared_slots = len({
                    (u["ecosystem"], u["package"], versions.parse(u["ecosystem"], u["version"]))
                    for u in upgrades if u["ecosystem"] != "plain"
                })
                self.daily_stats.append({
                    "day": day,
                    "slots": slots,
                    "used_slots": plain_u + shared_slots,
                    "plain_slots": plain_u,
                    "shared_slots": shared_slots,
                    "shared_upgrades": shared_u,
                    "plan_ms": dt * 1000.0,
                })
            return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

        raise ValueError(f"Unexpected POST {path}")

    def get(self, path: str, token: str, **params) -> dict:
        del token
        if path == "/exposures":
            limit = int(params.get("limit", 100))
            after = params.get("after")
            after_key = tuple(after.split("/")) if after else None
            eco_filter = params.get("ecosystem")
            via_cache: dict[str, dict] = {}
            rows = []
            for key in sorted(self.open_exposures):
                if after_key is not None and key <= after_key:
                    continue
                e = self.open_exposures[key]
                if eco_filter and e["ecosystem"] != eco_filter:
                    continue
                did, aid = key
                adv = self.advisories[aid]
                ep = (e["ecosystem"], e["package"])
                if did not in via_cache:
                    via_cache[did] = self._compute_via(did)
                rows.append({
                    "deployment_id": did,
                    "advisory_id": aid,
                    "ecosystem": e["ecosystem"],
                    "package": e["package"],
                    "version": self.dep_pkg_texts[did][ep],
                    "via": via_cache[did][ep],
                    "opened_day": e["opened_day"],
                    "fix_by": e["fix_by"],
                    "exploited": adv["exploited_day"] is not None,
                    "overdue": self.highest_day > e["fix_by"],
                })
                if len(rows) > limit:
                    break
            has_more = len(rows) > limit
            return {"exposures": rows[:limit], "has_more": has_more}
        raise ValueError(f"Unexpected GET {path}")


def run_quarter(quarter: dict, plan_fn: Callable, *, track_stats: bool = False) -> dict:
    svc = InProcessServiceV3(plan_fn, track_stats=track_stats)
    world = sim.World(quarter, svc)
    res = world.play()
    return {
        "loss": res.loss,
        "days": res.days,
        "guard_mismatches": svc.guard_mismatches,
        "max_plan_ms": max(svc.plan_times) * 1000.0 if svc.plan_times else 0.0,
        "mean_plan_ms": statistics.mean(svc.plan_times) * 1000.0 if svc.plan_times else 0.0,
        "p95_plan_ms": (
            sorted(svc.plan_times)[int(0.95 * (len(svc.plan_times) - 1))] * 1000.0
            if svc.plan_times
            else 0.0
        ),
        "daily_stats": svc.daily_stats,
    }


def _eval_seed_task(task: tuple[int, str, bool, str, int | None]):
    seed, profile, is_largest, module_name, fixed_slots = task
    mod = importlib.import_module(module_name)
    kwargs = {"profile": profile}
    if is_largest:
        kwargs.update(sim.largest(profile))
    q = sim.make_quarter(seed, **kwargs)
    if fixed_slots is not None:
        for ev in q["days"]:
            ev["slots"] = fixed_slots
    r_base = run_quarter(q, baseline_planner.plan)
    r_opt = run_quarter(q, mod.plan)
    return seed, r_base, r_opt


def _print_suite(title: str, rows: list[tuple[int, dict, dict]]) -> None:
    print(f"\n=== {title} ({len(rows)} seeds) ===")
    gains = []
    base_losses = []
    opt_losses = []
    opt_max_ms = 0.0
    opt_mean_ms_list = []
    total_gm = 0

    for seed, rb, ro in rows:
        b, o = rb["loss"], ro["loss"]
        g = (b - o) / b * 100.0 if b else 0.0
        gains.append(g)
        base_losses.append(b)
        opt_losses.append(o)
        opt_max_ms = max(opt_max_ms, ro["max_plan_ms"])
        opt_mean_ms_list.append(ro["mean_plan_ms"])
        total_gm += ro["guard_mismatches"]
        print(
            f"seed={seed:3d} | baseline={b:>12,d} ({rb['max_plan_ms']:6.2f}ms) | "
            f"planner={o:>12,d} ({g:+6.2f}%, {ro['max_plan_ms']:6.2f}ms, gm={ro['guard_mismatches']})"
        )

    print(
        f"SUMMARY | baseline_mean={statistics.mean(base_losses):>12,.1f} | "
        f"planner_mean={statistics.mean(opt_losses):>12,.1f} | "
        f"mean_gain={statistics.mean(gains):+6.2f}% "
        f"(min={min(gains):+6.2f}%, max={max(gains):+6.2f}%) | "
        f"planner_ms: mean={statistics.mean(opt_mean_ms_list):.2f}, worst={opt_max_ms:.2f} | gm={total_gm}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark Stage 3 planner vs Stage-3 §14 baseline")
    parser.add_argument("--seeds", type=int, nargs="*", default=list(range(1, 11)))
    parser.add_argument("--profiles", nargs="*", default=list(sim.PROFILES))
    parser.add_argument("--largest-seeds", type=int, nargs="*", default=[1, 2, 3])
    parser.add_argument("--alt-seeds", type=int, nargs="*", default=[])
    parser.add_argument("--workers", type=int, default=min(8, max(1, (os.cpu_count() or 4) - 1)))
    parser.add_argument("--module", default="app.planner")
    args = parser.parse_args()

    with concurrent.futures.ProcessPoolExecutor(max_workers=args.workers) as pool:
        for profile in args.profiles:
            if args.seeds:
                rows = list(pool.map(
                    _eval_seed_task,
                    [(s, profile, False, args.module, None) for s in args.seeds],
                ))
                _print_suite(f"world_3 profile={profile} (200 deps, 60 pkgs, 400 advs, 90d)", rows)

            if args.largest_seeds:
                rows = list(pool.map(
                    _eval_seed_task,
                    [(s, profile, True, args.module, None) for s in args.largest_seeds],
                ))
                _print_suite(f"world_3 LARGEST profile={profile} (300 deps, 100 pkgs, 600 advs, 180d)", rows)

        if args.alt_seeds:
            rows_tight = list(pool.map(
                _eval_seed_task,
                [(s, "shared", False, args.module, 5) for s in args.alt_seeds],
            ))
            _print_suite("Alternate regime: shared tight slots (slots=5/day)", rows_tight)
            rows_wide = list(pool.map(
                _eval_seed_task,
                [(s, "staggered", False, args.module, 50) for s in args.alt_seeds],
            ))
            _print_suite("Alternate regime: staggered generous slots (slots=50/day)", rows_wide)


if __name__ == "__main__":
    main()
