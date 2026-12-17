"""Offline in-process benchmark harness for Stage 4 planner using unmodified world_4.World.

Runs unmodified world_4.World quarters against an in-process adapter invoking
stage-4/app/planner.py and stage-4/app/baseline_planner.py with the Planner
Interface v4 contract:
    plan(day, slots, deployments, releases, advisories, exposures, outcomes)
        -> list[tuple[str, str, str, str]]

Verifies all world_4.World invariants (Rule 3, Rule 4 ignoring accepted exposures,
via, accepted_until, amendments, withdrawals, late scans, failed upgrades, and
interrupted teams) and measures quarter loss + worst-case latency across
standard, shared, staggered, and interrupted profiles plus largest(profile).
"""
from __future__ import annotations

import argparse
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
STAGE4_DIR = BENCH_DIR.parent
RESULT_DIR = STAGE4_DIR.parent


def _find_world_dir() -> Path:
    env = os.environ.get("WORLD4_DIR") or os.environ.get("WORLD3_DIR")
    if env:
        return Path(env)
    candidates = [
        RESULT_DIR.parent.parent / "starfield-buildathon-2026" / "challenges" / "exposure" / "test",
        Path("/mnt/c/Users/huang/project/dark-factory/starfield-buildathon-2026/challenges/exposure/test"),
        Path(r"C:\Users\huang\project\dark-factory\starfield-buildathon-2026\challenges\exposure\test"),
    ]
    for path in candidates:
        if (path / "world_4.py").is_file():
            return path
    raise FileNotFoundError("Could not locate world_4.py; set WORLD4_DIR")


WORLD_DIR = _find_world_dir()
if str(WORLD_DIR) not in sys.path:
    sys.path.insert(0, str(WORLD_DIR))
if str(STAGE4_DIR) not in sys.path:
    sys.path.insert(0, str(STAGE4_DIR))

try:
    import httpx  # noqa: F401
except ModuleNotFoundError:
    _httpx = types.ModuleType("httpx")
    _httpx.Client = object
    _httpx.Response = object
    _httpx.TimeoutException = Exception
    sys.modules["httpx"] = _httpx

import world_4 as sim  # noqa: E402
from app import baseline_planner, rules, versions  # noqa: E402


class InProcessServiceV4:
    """In-process Stage 4 service adapter matching world_4.World and v4 planner contract."""

    def __init__(self, plan_fn: Callable, *, check_guard: bool = True):
        self.plan_fn = plan_fn
        self.check_guard = check_guard
        self.plan_times: list[float] = []
        self.guard_mismatches = 0
        self.budget_hits = 0
        self.reset_state()

    def reset_state(self) -> None:
        self.seq = 0
        self.highest_day = 0
        self.deployments: dict[str, dict] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = defaultdict(list)
        self.all_releases: dict[tuple[str, str], dict[tuple, str]] = defaultdict(dict)
        self.all_requires: dict[tuple[tuple[str, str], tuple], list] = {}
        self.yanked_keys: dict[tuple[str, str], set[tuple]] = defaultdict(set)
        self.active_releases: dict[tuple[str, str], list[tuple]] = {}

        self.advisories: dict[str, dict] = {}
        self.adv_revisions: dict[str, list[tuple]] = {}
        self.adv_withdrawn: dict[str, tuple[int, int]] = {}
        self.adv_by_pkg: dict[tuple[str, str], list[str]] = defaultdict(list)

        self.scans: dict[str, list[tuple[int, int, dict]]] = defaultdict(list)
        self.latest_scan_moment: dict[str, tuple[int, int]] = {}
        self.ran_pkgs: dict[str, set[tuple[str, str]]] = defaultdict(set)
        self.live: dict[str, dict] = {}
        self.acceptances: dict[tuple[str, str], list[tuple[int, int]]] = defaultdict(list)
        self.plan_history: list[tuple[int, int, str, str, str, str, tuple, str]] = []

        self.plan_times.clear()
        self.guard_mismatches = 0
        self.budget_hits = 0

    def reset(self, body: dict) -> None:
        self.reset_state()
        for d in body["deployments"]:
            did = d["deployment_id"]
            self.deployments[did] = {
                "team_id": d["team_id"],
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "packages": {},
            }

    def _compute_via(self, pkgs: dict[tuple[str, str], tuple]) -> dict[tuple[str, str], list[str]]:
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

    def _covering(self, aid: str, at: tuple[int, int]):
        if aid in self.adv_withdrawn and self.adv_withdrawn[aid] <= at:
            return None
        revs = self.adv_revisions.get(aid)
        if not revs:
            return None
        best = None
        for r in revs:
            if (r[0], r[1]) <= at:
                best = (r[2], r[3])
            else:
                break
        return best

    def _moment(self, did: str, day: int, seq: int, running=None, aid: str | None = None) -> None:
        live = self.live.setdefault(did, {"running": {}, "texts": {}, "held": {}, "via": {}})
        if running is not None:
            pkgs = {ep: kv[0] for ep, kv in running.items()}
            texts = {ep: kv[1] for ep, kv in running.items()}
            live["running"] = pkgs
            live["texts"] = texts
            live["via"] = self._compute_via(pkgs)
            check = {a for ep in pkgs for a in self.adv_by_pkg.get(ep, ())}
            check |= set(live["held"])
        else:
            check = {aid}
        for changed in sorted(check):
            adv = self.advisories[changed]
            ep = (adv["ecosystem"], adv["package"])
            vkey = live["running"].get(ep)
            then = self._covering(changed, (day, seq))
            rec = live["held"].get(changed)
            if vkey is None or then is None or not baseline_planner.contains(then[0], vkey):
                if rec is not None:
                    del live["held"][changed]
                continue
            if rec is None:
                live["held"][changed] = {
                    "advisory_id": changed,
                    "ep": ep,
                    "opened_day": day,
                    "version": live["texts"][ep],
                    "via": live["via"][ep],
                }
            else:
                rec["version"] = live["texts"][ep]
                rec["via"] = live["via"][ep]

    def _rebuild(self, did: str) -> None:
        self.live.pop(did, None)
        moments = [(d, s, run, None) for d, s, run in self.scans.get(did, ())]
        for ep in self.ran_pkgs.get(did, ()):
            for aid in self.adv_by_pkg.get(ep, ()):
                for d, s, _, _ in self.adv_revisions[aid]:
                    moments.append((d, s, None, aid))
                if aid in self.adv_withdrawn:
                    wd, ws = self.adv_withdrawn[aid]
                    moments.append((wd, ws, None, aid))
        moments.sort(key=lambda m: (m[0], m[1]))
        for d, s, run, aid in moments:
            if run is not None or did in self.live:
                self._moment(did, d, s, run, aid)

    def _until(self, did: str, aid: str, day: int) -> int | None:
        return max(
            (u for f, u in self.acceptances.get((did, aid), ()) if f <= day <= u),
            default=None,
        )

    def _build_outcomes(self, day: int) -> list[dict]:
        lo = day - 14
        out = []
        for pday, pseq, did, tid, eco, pkg, vkey, vtext in self.plan_history:
            if pday < lo or pday >= day:
                continue
            ep = (eco, pkg)
            confirmed = False
            for sday, sseq, run in self.scans.get(did, ()):
                if (sday, sseq) > (pday, pseq):
                    kv = run.get(ep)
                    if kv is not None and kv[0] >= vkey:
                        confirmed = True
                        break
            out.append({
                "day": pday,
                "deployment_id": did,
                "team_id": tid,
                "ecosystem": eco,
                "package": pkg,
                "version": vtext,
                "confirmed": confirmed,
            })
        return out

    def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
        del token, key
        self.seq += 1
        seq = self.seq
        day = body["day"]
        if day > self.highest_day:
            self.highest_day = day

        if path == "/tokens":
            return 200, {"token": {k: v for k, v in body.items() if k != "token"}}

        if path == "/releases":
            eco = body.get("ecosystem", "plain")
            pkg = body["package"]
            ver_text = body["version"]
            vkey = versions.parse(eco, ver_text)
            ep = (eco, pkg)
            reqs_in = body.get("requires", [])
            parsed_reqs = [
                (
                    (eco, r["package"]),
                    (
                        None if r["range"]["introduced"] is None else versions.parse(eco, r["range"]["introduced"]),
                        None if r["range"]["fixed"] is None else versions.parse(eco, r["range"]["fixed"]),
                    ),
                )
                for r in reqs_in
            ]
            self.all_releases[ep][vkey] = ver_text
            if parsed_reqs:
                self.all_requires[(ep, vkey)] = parsed_reqs
                for did, live in self.live.items():
                    if live["running"].get(ep) == vkey:
                        live["via"] = self._compute_via(live["running"])
                        for rec in live["held"].values():
                            rec["via"] = live["via"][rec["ep"]]
            self.active_releases[ep] = sorted(
                (vk, vt, self.all_requires.get((ep, vk), []))
                for vk, vt in self.all_releases[ep].items()
                if vk not in self.yanked_keys[ep]
            )
            return 201, {"release": {**body, "ecosystem": eco, "requires": reqs_in}}

        if path == "/yanks":
            eco = body.get("ecosystem", "plain")
            pkg = body["package"]
            vkey = versions.parse(eco, body["version"])
            ep = (eco, pkg)
            self.yanked_keys[ep].add(vkey)
            self.active_releases[ep] = sorted(
                (vk, vt, self.all_requires.get((ep, vk), []))
                for vk, vt in self.all_releases[ep].items()
                if vk not in self.yanked_keys[ep]
            )
            return 200, {"yank": {**body, "ecosystem": eco}}

        if path == "/freezes":
            did = body["deployment_id"]
            self.freezes[did].append((body["from"], body["until"]))
            return 201, {"freeze": body}

        if path == "/acceptances":
            did = body["deployment_id"]
            aid = body["advisory_id"]
            until = body["until"]
            self.acceptances[(did, aid)].append((day, until))
            return 201, {"acceptance": {"deployment_id": did, "advisory_id": aid, "from": day, "until": until}}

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
                "amended_day": None,
                "withdrawn_day": None,
            }
            self.adv_revisions[aid] = [(day, seq, ranges, body["severity"])]
            self.adv_by_pkg[ep].append(aid)
            for did, live in self.live.items():
                if ep in live["running"]:
                    self._moment(did, day, seq, None, aid)
            return 201, {"advisory": {**body, "ecosystem": eco, "published_day": day, "exploited_day": None, "amended_day": None, "withdrawn_day": None}}

        if path.startswith("/advisories/") and path.endswith("/exploited"):
            aid = path.split("/")[2]
            since = body.get("since", day)
            self.advisories[aid]["exploited_day"] = since
            return 200, {"advisory": {"advisory_id": aid, "exploited_day": since}}

        if path.startswith("/advisories/") and path.endswith("/amendments"):
            aid = path.split("/")[2]
            adv = self.advisories[aid]
            eco = adv["ecosystem"]
            if "ranges" in body:
                adv["ranges"] = [
                    (
                        None if r["introduced"] is None else versions.parse(eco, r["introduced"]),
                        None if r["fixed"] is None else versions.parse(eco, r["fixed"]),
                    )
                    for r in body["ranges"]
                ]
            if "severity" in body:
                adv["severity"] = body["severity"]
            adv["amended_day"] = day
            self.adv_revisions[aid].append((day, seq, adv["ranges"], adv["severity"]))
            ep = (eco, adv["package"])
            for did, live in self.live.items():
                if ep in live["running"]:
                    self._moment(did, day, seq, None, aid)
            return 200, {"advisory": {"advisory_id": aid, "amended_day": day}}

        if path.startswith("/advisories/") and path.endswith("/withdrawal"):
            aid = path.split("/")[2]
            adv = self.advisories[aid]
            adv["withdrawn_day"] = day
            self.adv_withdrawn[aid] = (day, seq)
            ep = (adv["ecosystem"], adv["package"])
            for did, live in self.live.items():
                if ep in live["running"]:
                    self._moment(did, day, seq, None, aid)
            return 200, {"advisory": {"advisory_id": aid, "withdrawn_day": day}}

        if path.startswith("/deployments/") and path.endswith("/changes"):
            did = path.split("/")[2]
            dep = self.deployments[did]
            if "criticality" in body:
                dep["criticality"] = body["criticality"]
            if "windows" in body:
                dep["windows"] = list(body["windows"])
            return 200, {"deployment": {"deployment_id": did}}

        if path.startswith("/deployments/") and path.endswith("/scans"):
            did = path.split("/")[2]
            run = {}
            for p in body["packages"]:
                eco = p.get("ecosystem", "plain")
                pkg = p["package"]
                vt = p["version"]
                run[(eco, pkg)] = (versions.parse(eco, vt), vt)
            latest = self.latest_scan_moment.get(did, (-1, 0))
            self.scans[did].append((day, seq, run))
            self.ran_pkgs[did].update(run.keys())
            if day < self.highest_day:
                self._rebuild(did)
            else:
                self._moment(did, day, seq, run, None)
            if (day, seq) > latest:
                self.latest_scan_moment[did] = (day, seq)
                self.deployments[did]["packages"] = {ep: kv[0] for ep, kv in run.items()}
            return 200, {"deployment": {"deployment_id": did}}

        if path == "/plans":
            slots = body["slots"]
            deps_view = {}
            exposures_list = []
            active_advs = {aid: adv for aid, adv in self.advisories.items() if aid not in self.adv_withdrawn}
            for did, dep in self.deployments.items():
                pkgs = dep["packages"]
                reqs = {}
                for ep, vkey in pkgs.items():
                    edges = self.all_requires.get((ep, vkey))
                    if edges:
                        reqs[ep] = edges
                deps_view[did] = {
                    "team_id": dep["team_id"],
                    "criticality": dep["criticality"],
                    "windows": dep["windows"],
                    "frozen": any(f <= day <= u for f, u in self.freezes.get(did, ())),
                    "freezes": list(self.freezes.get(did, ())),
                    "packages": pkgs,
                    "requirements": reqs,
                }
                live = self.live.get(did)
                if live:
                    for aid in sorted(live["held"]):
                        rec = live["held"][aid]
                        adv = active_advs[aid]
                        exposures_list.append({
                            "deployment_id": did,
                            "advisory_id": aid,
                            "ecosystem": adv["ecosystem"],
                            "package": adv["package"],
                            "opened_day": rec["opened_day"],
                            "fix_by": sim.fix_by(rec["opened_day"], adv["severity"]),
                            "via": rec["via"],
                            "accepted_until": self._until(did, aid, day),
                        })

            outcomes = self._build_outcomes(day)
            t0 = time.perf_counter()
            with rules.search_budget() as bg:
                raw = self.plan_fn(day, slots, deps_view, self.active_releases, active_advs, exposures_list, outcomes)
                dt = time.perf_counter() - t0
                self.plan_times.append(dt)
                if self.check_guard:
                    bg.required = True
                    g = baseline_planner.guard(raw, day, slots, deps_view, self.active_releases, active_advs, exposures_list)
                    if g != raw:
                        self.guard_mismatches += 1
                        raw = g
                self.budget_hits += bg.hits

            upgrades = []
            for did, eco, pkg, vtext in raw:
                upgrades.append({"deployment_id": did, "ecosystem": eco, "package": pkg, "version": vtext})
                vkey = versions.parse(eco, vtext)
                self.plan_history.append((day, seq, did, self.deployments[did]["team_id"], eco, pkg, vkey, vtext))
            return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

        raise ValueError(f"Unexpected POST {path}")

    def get(self, path: str, token: str, **params) -> dict:
        del token
        if path == "/exposures":
            limit = int(params.get("limit", 500))
            after = params.get("after")
            after_key = tuple(after.split("/")) if after else None
            eco_filter = params.get("ecosystem")
            rows = []
            for did in sorted(self.deployments):
                live = self.live.get(did)
                if not live:
                    continue
                for aid in sorted(live["held"]):
                    key = (did, aid)
                    if after_key is not None and key <= after_key:
                        continue
                    rec = live["held"][aid]
                    adv = self.advisories[aid]
                    if eco_filter and adv["ecosystem"] != eco_filter:
                        continue
                    due = sim.fix_by(rec["opened_day"], adv["severity"])
                    until = self._until(did, aid, self.highest_day)
                    exp_day = adv["exploited_day"]
                    rows.append({
                        "deployment_id": did,
                        "advisory_id": aid,
                        "ecosystem": adv["ecosystem"],
                        "package": adv["package"],
                        "version": rec["version"],
                        "via": rec["via"],
                        "opened_day": rec["opened_day"],
                        "fix_by": due,
                        "exploited": exp_day is not None and exp_day <= self.highest_day,
                        "overdue": self.highest_day > due and until is None,
                        "accepted_until": until,
                    })
                    if len(rows) > limit:
                        break
                if len(rows) > limit:
                    break
            return {"exposures": rows[:limit], "has_more": len(rows) > limit}
        raise ValueError(f"Unexpected GET {path}")


def run_quarter(quarter: dict, plan_fn: Callable, *, check_guard: bool = True) -> dict:
    svc = InProcessServiceV4(plan_fn, check_guard=check_guard)
    world = sim.World(quarter, svc)
    res = world.play()
    times_ms = [t * 1000.0 for t in svc.plan_times]
    return {
        "loss": res.loss,
        "days": res.days,
        "mean_plan_ms": statistics.mean(times_ms) if times_ms else 0.0,
        "max_plan_ms": max(times_ms) if times_ms else 0.0,
        "guard_mismatches": svc.guard_mismatches,
        "budget_hits": svc.budget_hits,
    }


def _eval_pair(args: tuple[int, str, str, bool]) -> tuple[int, dict, dict]:
    seed, profile, mod_name, is_largest = args
    kwargs = {"profile": profile}
    if is_largest:
        kwargs.update(sim.largest(profile))
    q = sim.make_quarter(seed, **kwargs)
    cand_mod = importlib.import_module(mod_name)
    rb = run_quarter(q, baseline_planner.plan, check_guard=False)
    rc = run_quarter(q, cand_mod.plan, check_guard=True)
    return seed, rb, rc


def main() -> None:
    ap = argparse.ArgumentParser(description="Stage 4 world_4 offline benchmark")
    ap.add_argument("--seeds", type=int, nargs="+", default=list(range(1, 11)))
    ap.add_argument("--profiles", nargs="+", default=list(sim.PROFILES))
    ap.add_argument("--planner", default="app.planner")
    ap.add_argument("--largest", action="store_true")
    ap.add_argument("--workers", type=int, default=min(6, os.cpu_count() or 1))
    args = ap.parse_args()

    t_start = time.perf_counter()
    for profile in args.profiles:
        tag = f"largest({profile})" if args.largest else profile
        print(f"\n=== Stage 4 world_4 benchmark: {tag} (seeds={args.seeds}) ===", flush=True)
        jobs = [(s, profile, args.planner, args.largest) for s in args.seeds]
        if args.workers > 1 and len(jobs) > 1:
            with concurrent.futures.ProcessPoolExecutor(max_workers=args.workers) as pool:
                results = list(pool.map(_eval_pair, jobs))
        else:
            results = [_eval_pair(j) for j in jobs]

        b_losses, c_losses, gains, max_ms, mean_ms = [], [], [], [], []
        total_gm = 0
        total_hits = 0
        for seed, rb, rc in results:
            gain = (rb["loss"] - rc["loss"]) / rb["loss"] * 100.0 if rb["loss"] else 0.0
            b_losses.append(rb["loss"])
            c_losses.append(rc["loss"])
            gains.append(gain)
            max_ms.append(rc["max_plan_ms"])
            mean_ms.append(rc["mean_plan_ms"])
            total_gm += rc["guard_mismatches"]
            total_hits += rc["budget_hits"]
            print(
                f"  seed={seed:3d} | base={rb['loss']:>13,d} | plan={rc['loss']:>13,d} | "
                f"gain={gain:+6.2f}% | mean={rc['mean_plan_ms']:5.1f}ms max={rc['max_plan_ms']:6.1f}ms | "
                f"gm={rc['guard_mismatches']} hits={rc['budget_hits']}",
                flush=True,
            )
        print(
            f"SUMMARY {tag:22s} | base_mean={statistics.mean(b_losses):>13,.0f} | "
            f"plan_mean={statistics.mean(c_losses):>13,.0f} | "
            f"mean_gain={statistics.mean(gains):+6.2f}% (min={min(gains):+6.2f}%, max={max(gains):+6.2f}%) | "
            f"mean_ms={statistics.mean(mean_ms):5.2f} worst_ms={max(max_ms):6.2f} | "
            f"gm={total_gm} hits={total_hits}",
            flush=True,
        )
    print(f"\nElapsed: {time.perf_counter() - t_start:.1f}s")


if __name__ == "__main__":
    main()
