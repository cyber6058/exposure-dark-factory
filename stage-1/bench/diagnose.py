"""Diagnostic analyzer for Stage 1 quarter loss breakdown on world_1."""
from __future__ import annotations

import statistics
import sys
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import benchmark as bench  # noqa: E402
from app import baseline_planner, planner  # noqa: E402
import world_1 as sim  # noqa: E402


def diagnose_quarter(seed: int, plan_fn, *, largest: bool = False) -> None:
    q = sim.make_quarter(seed, **(sim.largest() if largest else {}))
    svc = bench.InProcessService(plan_fn, track_stats=True)
    world = sim.World(q, svc)

    cat_loss = {
        "unfixable_pending": 0,
        "outside_window": 0,
        "congested_in_window": 0,
    }
    mult_loss = {
        "base_1x": 0,
        "overdue_5x": 0,
        "exploited_10x": 0,
        "both_50x": 0,
    }
    adv_kind_loss = {
        "already_fixed_at_pub": 0,
        "pending_at_pub": 0,
    }
    adv_fixed_at_pub: dict[str, bool] = {}

    congested_days = 0
    total_slots = 0
    total_upgrades = 0
    total_spare_slots = 0
    window_wait_loss = {1: 0, 2: 0, 7: 0}

    while not world.finished():
        day = world.day
        events = world.quarter["days"][day]
        # Track releases before advisories
        world.publish(events)
        for adv in events["advisories"]:
            aid = adv["advisory_id"]
            pkg = adv["package"]
            fixed = adv["ranges"][0]["fixed"]
            adv_fixed_at_pub[aid] = fixed in world.releases.get(pkg, set())

        world.change(events.get("changes", ()))
        world.rotate(events.get("tokens", ()))
        for change in events["deploys"]:
            running = world.truth[change["deployment_id"]]
            for package, v in change["packages"].items():
                if v is None:
                    running.pop(package, None)
                else:
                    running[package] = v
        world.report()
        world.plan(events["slots"])

        st = svc.daily_stats[-1]
        total_slots += st["slots"]
        total_upgrades += st["upgrades"]
        if st["closable_pairs"] > st["slots"]:
            congested_days += 1
        else:
            total_spare_slots += st["slots"] - st["closable_pairs"]

        # Loss breakdown after plan carried out
        held = [(d, a) for d, running in world.truth.items() for a in world.holding(d, running)]
        world.began = {pair: world.began.get(pair, day) for pair in held}
        for d, a in held:
            due = world.due(a, world.began[(d, a)], day)
            adv = world.advisories[a]
            exp_day = adv["exploited_day"]
            w = sim.weight(world.criticality(d, day), adv["severity"], exp_day, day, due)
            world.result.loss += w

            is_exp = exp_day is not None and exp_day <= day
            is_late = day > due
            if is_exp and is_late:
                mult_loss["both_50x"] += w
            elif is_exp:
                mult_loss["exploited_10x"] += w
            elif is_late:
                mult_loss["overdue_5x"] += w
            else:
                mult_loss["base_1x"] += w

            if adv_fixed_at_pub.get(a, True):
                adv_kind_loss["already_fixed_at_pub"] += w
            else:
                adv_kind_loss["pending_at_pub"] += w

            pkg = adv["package"]
            cur = world.truth[d][pkg]
            closers = [
                v for v in world.releases.get(pkg, ())
                if sim.version(cur) < sim.version(v) and not sim.inside(v, adv["ranges"])
            ]
            if not closers:
                cat_loss["unfixable_pending"] += w
            elif day % 7 not in world.deployments[d]["windows"]:
                cat_loss["outside_window"] += w
            else:
                cat_loss["congested_in_window"] += w

            nw = len(world.deployments[d]["windows"])
            window_wait_loss[nw] = window_wait_loss.get(nw, 0) + w

        world.day += 1
        world.result.days = world.day

    total = world.result.loss
    label = f"largest seed={seed}" if largest else f"standard seed={seed}"
    print(f"\n=== Loss diagnosis ({label}): total = {total:,d} ===")
    print(f"Slots: total={total_slots}, upgrades={total_upgrades}, congested_days={congested_days}/{world.day}, spare_slots_after_reactive={total_spare_slots}")
    print("By state after plan:")
    for k, v in cat_loss.items():
        print(f"  {k:24s}: {v:>12,d} ({v/total*100:5.1f}%)")
    print("By multiplier:")
    for k, v in mult_loss.items():
        print(f"  {k:24s}: {v:>12,d} ({v/total*100:5.1f}%)")
    print("By advisory fix availability at publication:")
    for k, v in adv_kind_loss.items():
        print(f"  {k:24s}: {v:>12,d} ({v/total*100:5.1f}%)")
    print("By deployment window count:")
    for k, v in sorted(window_wait_loss.items()):
        print(f"  windows={k:<16d}: {v:>12,d} ({v/total*100:5.1f}%)")


if __name__ == "__main__":
    print("=== BASELINE (§14) ===")
    diagnose_quarter(1, baseline_planner.plan)
    print("\n=== OPTIMIZED PLANNER ===")
    diagnose_quarter(1, planner.plan)
