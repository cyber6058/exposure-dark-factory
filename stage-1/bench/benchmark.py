"""Offline in-process benchmark harness for Stage 1 planner using world_1.py.

Runs unmodified world_1.World quarters against an in-process adapter invoking
stage-1/app/planner.py and stage-1/app/baseline_planner.py with the Stage 1
contract:
    plan(day, slots, deployments, releases, advisories, exposures)
        -> list[tuple[str, str, tuple[int, int, int]]]

No network calls; verifies all world_1.World invariants (including rules 3/4
and daily exposure comparison) on every simulated day, and measures exact
quarter loss + worst-case plan latency across standard seeds, max-volume
largest() quarters, alternate slot regimes, and synthetic 180k-exposure stress.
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
from pathlib import Path
from typing import Callable

BENCH_DIR = Path(__file__).resolve().parent
STAGE1_DIR = BENCH_DIR.parent
RESULT_DIR = STAGE1_DIR.parent


def _find_world1_dir() -> Path:
    env = os.environ.get("WORLD1_DIR")
    if env:
        return Path(env)
    candidates = [
        RESULT_DIR.parent.parent / "starfield-buildathon-2026" / "challenges" / "exposure" / "test",
        Path("/mnt/c/Users/huang/project/dark-factory/starfield-buildathon-2026/challenges/exposure/test"),
        Path(r"C:\Users\huang\project\dark-factory\starfield-buildathon-2026\challenges\exposure\test"),
    ]
    for path in candidates:
        if (path / "world_1.py").is_file():
            return path
    raise FileNotFoundError(
        "Could not locate world_1.py; set WORLD1_DIR to challenges/exposure/test"
    )


WORLD1_DIR = _find_world1_dir()
if str(WORLD1_DIR) not in sys.path:
    sys.path.insert(0, str(WORLD1_DIR))
if str(STAGE1_DIR) not in sys.path:
    sys.path.insert(0, str(STAGE1_DIR))

try:
    import httpx  # noqa: F401
except ModuleNotFoundError:
    _httpx = types.ModuleType("httpx")
    _httpx.Client = object
    _httpx.Response = object
    _httpx.TimeoutException = Exception
    sys.modules["httpx"] = _httpx

import world_1 as sim  # noqa: E402
from app import baseline_planner  # noqa: E402


def _parse_ver(text: str) -> tuple[int, int, int]:
    return sim.version(text)


def _fmt_ver(v: tuple[int, int, int]) -> str:
    return f"{v[0]}.{v[1]}.{v[2]}"


def _in_ranges(v: tuple[int, int, int], ranges: list[tuple]) -> bool:
    for lo, hi in ranges:
        if (lo is None or v >= lo) and (hi is None or v < hi):
            return True
    return False


class InProcessService:
    """Minimal in-process Stage 1 service implementation for world_1.World."""

    def __init__(self, plan_fn: Callable, *, track_stats: bool = False):
        self.plan_fn = plan_fn
        self.track_stats = track_stats
        self.plan_times: list[float] = []
        self.daily_stats: list[dict] = []
        self.reset_state()

    def reset_state(self) -> None:
        self.highest_day = 0
        self.deployments: dict[str, dict] = {}
        self.releases: dict[str, list[tuple[int, int, int]]] = {}
        self.release_sets: dict[str, set[tuple[int, int, int]]] = {}
        self.advisories: dict[str, dict] = {}
        self.adv_by_pkg: dict[str, list[str]] = {}
        self.open_exposures: dict[tuple[str, str], dict] = {}
        self.plan_times.clear()
        self.daily_stats.clear()

    def reset(self, body: dict) -> None:
        self.reset_state()
        for d in body["deployments"]:
            self.deployments[d["deployment_id"]] = {
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "packages": {},
            }

    def _refresh_deployment_exposures(self, did: str, day: int) -> None:
        pkgs = self.deployments[did]["packages"]
        to_close = []
        for (edid, aid) in self.open_exposures:
            if edid != did:
                continue
            adv = self.advisories[aid]
            cur = pkgs.get(adv["package"])
            if cur is None or not _in_ranges(cur, adv["ranges"]):
                to_close.append((edid, aid))
        for key in to_close:
            del self.open_exposures[key]
        for pkg, cur in pkgs.items():
            for aid in self.adv_by_pkg.get(pkg, ()):
                adv = self.advisories[aid]
                if _in_ranges(cur, adv["ranges"]):
                    key = (did, aid)
                    if key not in self.open_exposures:
                        self.open_exposures[key] = {
                            "deployment_id": did,
                            "advisory_id": aid,
                            "opened_day": day,
                            "fix_by": sim.fix_by(day, adv["severity"]),
                        }

    def _open_for_advisory(self, aid: str, day: int) -> None:
        adv = self.advisories[aid]
        pkg = adv["package"]
        ranges = adv["ranges"]
        due = sim.fix_by(day, adv["severity"])
        for did, dep in self.deployments.items():
            cur = dep["packages"].get(pkg)
            if cur is not None and _in_ranges(cur, ranges):
                key = (did, aid)
                if key not in self.open_exposures:
                    self.open_exposures[key] = {
                        "deployment_id": did,
                        "advisory_id": aid,
                        "opened_day": day,
                        "fix_by": due,
                    }

    def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
        del token, key
        day = body["day"]
        if day > self.highest_day:
            self.highest_day = day

        if path == "/releases":
            pkg = body["package"]
            v = _parse_ver(body["version"])
            rset = self.release_sets.setdefault(pkg, set())
            if v not in rset:
                rset.add(v)
                lst = self.releases.setdefault(pkg, [])
                bisect.insort(lst, v)
            return 201, {"release": body}

        if path == "/advisories":
            aid = body["advisory_id"]
            pkg = body["package"]
            ranges = [
                (
                    None if r["introduced"] is None else _parse_ver(r["introduced"]),
                    None if r["fixed"] is None else _parse_ver(r["fixed"]),
                )
                for r in body["ranges"]
            ]
            self.advisories[aid] = {
                "package": pkg,
                "ranges": ranges,
                "severity": body["severity"],
                "likelihood": body["likelihood"],
                "published_day": day,
                "exploited_day": None,
            }
            self.adv_by_pkg.setdefault(pkg, []).append(aid)
            self._open_for_advisory(aid, day)
            return 201, {"advisory": {**body, "published_day": day, "exploited_day": None}}

        if path.startswith("/advisories/") and path.endswith("/exploited"):
            aid = path.split("/")[2]
            self.advisories[aid]["exploited_day"] = day
            return 200, {"advisory": {"advisory_id": aid, "exploited_day": day}}

        if path.startswith("/deployments/") and path.endswith("/scans"):
            did = path.split("/")[2]
            self.deployments[did]["packages"] = {
                row["package"]: _parse_ver(row["version"]) for row in body["packages"]
            }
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
            exposures_list = list(self.open_exposures.values())
            t0 = time.perf_counter()
            raw_upgrades = self.plan_fn(
                day,
                slots,
                self.deployments,
                self.releases,
                self.advisories,
                exposures_list,
            )
            dt = time.perf_counter() - t0
            self.plan_times.append(dt)

            if self.track_stats:
                closable_pairs = set()
                for e in exposures_list:
                    did, aid = e["deployment_id"], e["advisory_id"]
                    dep = self.deployments[did]
                    if day % 7 not in dep["windows"]:
                        continue
                    adv = self.advisories[aid]
                    pkg = adv["package"]
                    cur = dep["packages"][pkg]
                    if baseline_planner.first_fix(self.releases[pkg], cur, adv["ranges"]) is not None:
                        closable_pairs.add((did, pkg))
                self.daily_stats.append({
                    "day": day,
                    "slots": slots,
                    "open_exposures": len(exposures_list),
                    "closable_pairs": len(closable_pairs),
                    "upgrades": len(raw_upgrades),
                    "plan_ms": dt * 1000.0,
                })

            upgrades = [
                {"deployment_id": did, "package": pkg, "version": _fmt_ver(ver)}
                for did, pkg, ver in raw_upgrades
            ]
            return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

        raise ValueError(f"Unexpected POST {path}")

    def get(self, path: str, token: str, **params) -> dict:
        del token
        if path == "/exposures":
            limit = int(params.get("limit", 100))
            after = params.get("after")
            after_key = tuple(after.split("/")) if after else None
            rows = []
            for key in sorted(self.open_exposures):
                if after_key is not None and key <= after_key:
                    continue
                e = self.open_exposures[key]
                did, aid = key
                adv = self.advisories[aid]
                pkg = adv["package"]
                rows.append({
                    "deployment_id": did,
                    "advisory_id": aid,
                    "package": pkg,
                    "version": _fmt_ver(self.deployments[did]["packages"][pkg]),
                    "opened_day": e["opened_day"],
                    "fix_by": e["fix_by"],
                    "exploited": adv["exploited_day"] is not None,
                    "overdue": self.highest_day > e["fix_by"],
                })
            has_more = len(rows) > limit
            return {"exposures": rows[:limit], "has_more": has_more}
        raise ValueError(f"Unexpected GET {path}")


def run_quarter(quarter: dict, plan_fn: Callable, *, track_stats: bool = False) -> dict:
    svc = InProcessService(plan_fn, track_stats=track_stats)
    world = sim.World(quarter, svc)
    res = world.play()
    return {
        "loss": res.loss,
        "days": res.days,
        "max_plan_ms": max(svc.plan_times) * 1000.0 if svc.plan_times else 0.0,
        "mean_plan_ms": statistics.mean(svc.plan_times) * 1000.0 if svc.plan_times else 0.0,
        "p95_plan_ms": (
            sorted(svc.plan_times)[int(0.95 * (len(svc.plan_times) - 1))] * 1000.0
            if svc.plan_times
            else 0.0
        ),
        "daily_stats": svc.daily_stats,
    }


def _eval_seed_task(task: tuple[int, str, str, int | None]):
    seed, profile, module_name, fixed_slots = task
    mod = importlib.import_module(module_name)
    q = sim.make_quarter(seed, **(sim.largest() if profile == "largest" else {}))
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
    base_max_ms = 0.0
    opt_max_ms = 0.0
    opt_mean_ms_list = []

    for seed, rb, ro in rows:
        b, o = rb["loss"], ro["loss"]
        g = (b - o) / b * 100.0 if b else 0.0
        gains.append(g)
        base_losses.append(b)
        opt_losses.append(o)
        base_max_ms = max(base_max_ms, rb["max_plan_ms"])
        opt_max_ms = max(opt_max_ms, ro["max_plan_ms"])
        opt_mean_ms_list.append(ro["mean_plan_ms"])
        print(
            f"seed={seed:3d} | baseline={b:>12,d} ({rb['max_plan_ms']:5.2f}ms) | "
            f"planner={o:>12,d} ({g:+6.2f}%, {ro['max_plan_ms']:5.2f}ms)"
        )

    print(
        f"SUMMARY | baseline_mean={statistics.mean(base_losses):>12,.1f} | "
        f"planner_mean={statistics.mean(opt_losses):>12,.1f} | "
        f"mean_gain={statistics.mean(gains):+6.2f}% "
        f"(min={min(gains):+6.2f}%, max={max(gains):+6.2f}%) | "
        f"planner_ms: mean={statistics.mean(opt_mean_ms_list):.2f}, worst={opt_max_ms:.2f}"
    )


def _run_stress(module_name: str) -> None:
    mod = importlib.import_module(module_name)
    print("\n=== Max-volume synthetic stress (single-threaded latency) ===")
    # 1. Randomized realistic max-volume snapshot
    rng = sim.stream(999, "stress")
    packages = [f"pkg-{i:03}" for i in range(100)]
    releases = {p: [(1, i // 10, i % 10) for i in range(30)] for p in packages}
    deployments = {
        f"d{i:03}": {
            "criticality": rng.randint(1, 5),
            "windows": list(range(7)) if i % 2 == 0 else [179 % 7],
            "packages": {p: releases[p][rng.randrange(0, 20)] for p in rng.sample(packages, 30)},
        }
        for i in range(300)
    }
    advisories = {}
    adv_by_pkg: dict[str, list[str]] = {}
    for i in range(600):
        aid = f"ADV-{i:04}"
        p = packages[i % 100]
        vers = releases[p]
        ranges = []
        for _ in range(rng.randint(1, 4)):
            lo_idx = rng.randrange(0, 22)
            hi_idx = rng.randrange(lo_idx + 1, 30)
            ranges.append((vers[lo_idx], vers[hi_idx] if rng.random() < 0.85 else None))
        pub = rng.randint(0, 178)
        exp = rng.randint(pub + 1, 179) if rng.random() < 0.25 else None
        advisories[aid] = {
            "package": p,
            "ranges": ranges,
            "severity": rng.randint(10, 100),
            "likelihood": rng.randint(1, 900),
            "published_day": pub,
            "exploited_day": exp,
        }
        adv_by_pkg.setdefault(p, []).append(aid)
    exposures = [
        {
            "deployment_id": did,
            "advisory_id": aid,
            "opened_day": advisories[aid]["published_day"],
            "fix_by": sim.fix_by(advisories[aid]["published_day"], advisories[aid]["severity"]),
        }
        for did, dep in deployments.items()
        for p, v in dep["packages"].items()
        for aid in adv_by_pkg.get(p, ())
        if _in_ranges(v, advisories[aid]["ranges"])
    ]
    for label, fn in (("baseline", baseline_planner.plan), ("planner", mod.plan)):
        times = []
        out = None
        for _ in range(5):
            t0 = time.perf_counter()
            out = fn(179, 1000, deployments, releases, advisories, exposures)
            times.append((time.perf_counter() - t0) * 1000.0)
        ok = baseline_planner.guard(out, 179, 1000, deployments, releases, advisories, exposures) == out
        print(
            f"  rand-max ({len(exposures):6,d} exps) {label:8s}: upgrades={len(out):4d} | "
            f"guard_exact={ok} | median={statistics.median(times):6.2f}ms, max={max(times):6.2f}ms"
        )

    # 2. Extreme 180,000 simultaneous open exposures ceiling
    deps_180k = {
        f"d{i:03}": {
            "criticality": (i % 5) + 1,
            "windows": [0, 1, 2, 3, 4, 5, 6],
            "packages": {packages[j]: (1, 0, 0) for j in range(30)},
        }
        for i in range(300)
    }
    advs_180k = {
        f"A{i:04}": {
            "package": packages[i % 30],
            "ranges": [((1, 0, 0), (1, 2, 0))],
            "severity": 80,
            "likelihood": 300,
            "published_day": 0,
            "exploited_day": None,
        }
        for i in range(600)
    }
    exps_180k = [
        {"deployment_id": did, "advisory_id": aid, "opened_day": 0, "fix_by": 30}
        for did in deps_180k
        for aid in advs_180k
    ]
    for label, fn in (("baseline", baseline_planner.plan), ("planner", mod.plan)):
        times = []
        out = None
        for _ in range(5):
            t0 = time.perf_counter()
            out = fn(10, 1000, deps_180k, releases, advs_180k, exps_180k)
            times.append((time.perf_counter() - t0) * 1000.0)
        ok = baseline_planner.guard(out, 10, 1000, deps_180k, releases, advs_180k, exps_180k) == out
        print(
            f"  ceil-180k({len(exps_180k):6,d} exps) {label:8s}: upgrades={len(out):4d} | "
            f"guard_exact={ok} | median={statistics.median(times):6.2f}ms, max={max(times):6.2f}ms"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark Stage 1 planner vs §14 baseline")
    parser.add_argument("--seeds", type=int, nargs="+", default=list(range(1, 21)))
    parser.add_argument("--largest-seeds", type=int, nargs="+", default=[1, 2, 3, 4, 5])
    parser.add_argument("--alt-seeds", type=int, nargs="+", default=[1, 2, 3])
    parser.add_argument("--workers", type=int, default=min(8, max(1, (os.cpu_count() or 4) - 1)))
    parser.add_argument("--module", default="app.planner")
    args = parser.parse_args()

    with concurrent.futures.ProcessPoolExecutor(max_workers=args.workers) as pool:
        if args.seeds:
            rows = list(pool.map(_eval_seed_task, [(s, "standard", args.module, None) for s in args.seeds]))
            _print_suite("Standard world_1 quarters (200 deps, 60 pkgs, 400 advs, 90d)", rows)

        if args.largest_seeds:
            rows = list(pool.map(_eval_seed_task, [(s, "largest", args.module, None) for s in args.largest_seeds]))
            _print_suite("Largest world_1 quarters (300 deps, 100 pkgs, 600 advs, 180d)", rows)

        if args.alt_seeds:
            rows_tight = list(pool.map(_eval_seed_task, [(s, "standard", args.module, 8) for s in args.alt_seeds]))
            _print_suite("Alternate regime: tight slots (slots=8/day)", rows_tight)
            rows_wide = list(pool.map(_eval_seed_task, [(s, "standard", args.module, 80) for s in args.alt_seeds]))
            _print_suite("Alternate regime: generous slots (slots=80/day)", rows_wide)

    _run_stress(args.module)


if __name__ == "__main__":
    main()
