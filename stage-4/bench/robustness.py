"""Held-out robustness & adversarial regime sweep for the Stage 4 planner."""
from __future__ import annotations

import concurrent.futures
import statistics
import sys
import time
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
STAGE4_DIR = BENCH_DIR.parent
for p in (str(BENCH_DIR), str(STAGE4_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import benchmark as b  # noqa: E402
import world_4 as sim  # noqa: E402
from app import baseline_planner, planner  # noqa: E402


def _eval_heldout(args):
    seed, profile, is_largest, regime = args
    kwargs = {"profile": profile}
    if is_largest:
        kwargs.update(sim.largest(profile))
    q = sim.make_quarter(seed, **kwargs)
    if regime == "tight5":
        for ev in q["days"]:
            ev["slots"] = 5
    elif regime == "wide50":
        for ev in q["days"]:
            ev["slots"] = 50
    elif regime == "slots0":
        for ev in q["days"]:
            ev["slots"] = 0
    elif regime == "all_frozen":
        for d in q["reset"]["deployments"]:
            q["days"][0]["freezes"].append({
                "deployment_id": d["deployment_id"], "from": 0, "until": len(q["days"]) + 5, "by": "ops"
            })
    elif regime == "no_fixable":
        for ev in q["days"]:
            for adv in ev["advisories"]:
                for r in adv["ranges"]:
                    r["fixed"] = None
    rb = b.run_quarter(q, baseline_planner.plan, check_guard=False)
    ro = b.run_quarter(q, planner.plan, check_guard=True)
    return seed, profile, regime, rb["loss"], ro["loss"], ro["max_plan_ms"], ro["guard_mismatches"], ro["budget_hits"]


def _summarize(label: str, rows):
    ratios = []
    gains = []
    max_ms = 0.0
    gm = 0
    hits = 0
    for _, _, _, bl, ol, ms, g, h in rows:
        ratios.append(ol / bl if bl else 1.0)
        gains.append((bl - ol) / bl * 100.0 if bl else 0.0)
        max_ms = max(max_ms, ms)
        gm += g
        hits += h
    print(
        f"{label:38s} | n={len(rows):2d} | mean_gain={statistics.mean(gains):+6.2f}% "
        f"(min={min(gains):+6.2f}%, worst_ratio={max(ratios):.4f}) | max_ms={max_ms:6.1f} | gm={gm} hits={hits}",
        flush=True,
    )


def main() -> None:
    t0 = time.perf_counter()
    with concurrent.futures.ProcessPoolExecutor(max_workers=6) as pool:
        for profile in sim.PROFILES:
            rows = list(pool.map(_eval_heldout, [(s, profile, False, "normal") for s in range(101, 111)]))
            _summarize(f"held-out {profile} (s101-110)", rows)

        for profile in sim.PROFILES:
            rows = list(pool.map(_eval_heldout, [(s, profile, True, "normal") for s in (101, 102)]))
            _summarize(f"held-out LARGEST {profile} (s101-102)", rows)

        for regime in ("tight5", "wide50", "slots0", "all_frozen", "no_fixable"):
            rows = list(pool.map(_eval_heldout, [(s, "interrupted", False, regime) for s in (101, 102, 103)]))
            _summarize(f"regime interrupted/{regime} (s101-103)", rows)

    print(f"\nRobustness sweep completed in {time.perf_counter() - t0:.1f}s")


if __name__ == "__main__":
    main()
