"""Optimized Stage 1 patch planner.

Principles:
1. Target-version dominance (exact per-package bitmasks):
   Prefer safe and dominant releases. For incomparable versions, shortlist by
   current risk and evaluate discounted benefit within a fixed work budget.
   Use the section 14 policy for pairs beyond that budget.
2. Multi-day risk forecasting (exact overdue 5x cliff + Bayesian exploit hazard):
   Model each exposure's expected daily weight over a rolling horizon H using:
     - exact deterministic 5x overdue transition at t > fix_by
     - Bayesian posterior exploit probability from advisory likelihood & age
   Using linear-in-hazard decomposition (a + b * (1 - exp(-dt/tau))) with sparse
   overdue cliffs, aggregating arbitrary numbers of exposures per (deployment, package)
   runs in O(1) per exposure and O(H) per pair.
3. Shadow-price deferral & pending-fix merge (unified Bellman objective):
   Estimate the fleet's steady-state marginal slot daily rate `lam`. For each
   candidate eligible today, compute its exact discounted opportunity cost of
   deferring to its best future maintenance window (or leaving unpatched in H):
       Score(j) = min_{t in E_j(t>0) U {H}} sum_{s=0}^{t-1} gamma^s * (w_j(s) - lam)
   When a candidate still leaves an imminent pending-fix advisory open
   (fixed > latest release, recently published), truncate w_j(s) = 0 from the
   next maintenance window on/after expected fix arrival so slots are not wasted
   double-patching the same (deployment, package) unless short-term risk exceeds
   the full discounted slot cost.
4. Strict Rule 3 / Rule 4 compliance & spare-slot hygiene:
   Guarantees every returned upgrade obeys Rule 3, ensures no closable open
   exposure is left unpatched when len(upgrades) < slots (Rule 4), and uses any
   remaining spare slots to proactively advance stale packages to the newest
   completely safe release without ever opening an exposure.

Stateless, deterministic, read-only on inputs, Python stdlib only.
"""
from __future__ import annotations

import bisect
import math
from collections import defaultdict
from itertools import accumulate
from operator import xor

from .baseline_planner import first_fix

_HORIZON = 21
_DISCOUNT = 0.96
_TAU = 10.0
_INV_TAU = -1.0 / _TAU
_MAX_AGE_EXP = 7000  # exp(-700) == 0.0 in IEEE-754; prevents int->float overflow on huge days
_PENDING_MAX_AGE = 5
_WEEK_SLOTS_MULT = 5.5
_CANDIDATES = 4
_EVALUATION_STEPS = 60_000

_GAMMAS = tuple(_DISCOUNT ** dt for dt in range(_HORIZON))
_DECAYS = tuple(1.0 - math.exp(-dt / _TAU) for dt in range(_HORIZON))
_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def _fix_by(opened_day: int, severity: int) -> int:
    for floor, days in _BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180


def _index_packages(day: int, releases: dict, advisories: dict):
    """Build per-package advisory lists, version bitmasks, newest safe indices,
    newest-dominance suffixes, and imminent pending-fix publication days."""
    advs_by_pkg: dict[str, list[str]] = defaultdict(list)
    for aid in sorted(advisories):
        advs_by_pkg[advisories[aid]["package"]].append(aid)

    cover_masks: dict[str, list[int]] = {}
    safe_latest_idx: dict[str, int] = {}
    newest_dom_from: dict[str, int] = {}
    ver_to_idx: dict[str, dict[tuple[int, int, int], int]] = {}
    aid_to_bit: dict[str, int] = {}
    pending_pub_day: dict[str, int] = {}

    for pkg, vers in releases.items():
        n = len(vers)
        if not n:
            cover_masks[pkg] = []
            safe_latest_idx[pkg] = -1
            newest_dom_from[pkg] = 0
            ver_to_idx[pkg] = {}
            continue
        ver_to_idx[pkg] = {v: i for i, v in enumerate(vers)}
        # Toggle at merged interval boundaries so even long, overlapping
        # ranges only cost two updates per disjoint run, then one prefix scan.
        changes = [0] * (n + 1)
        pkg_advs = advs_by_pkg.get(pkg)
        newest = vers[-1]
        if pkg_advs:
            for bit_i, aid in enumerate(pkg_advs):
                bit = 1 << bit_i
                aid_to_bit[aid] = bit
                adv = advisories[aid]
                pending = False
                intervals = []
                for lo, hi in adv["ranges"]:
                    i0 = 0 if lo is None else bisect.bisect_left(vers, lo)
                    i1 = n if hi is None else bisect.bisect_left(vers, hi)
                    if i0 < i1:
                        intervals.append((i0, i1))
                    if hi is not None and hi > newest:
                        pending = True
                end = -1
                for start, stop in sorted(intervals):
                    if stop > end:
                        changes[max(end, start)] ^= bit
                        changes[stop] ^= bit
                        end = stop
                if pending and (day - adv["published_day"]) <= _PENDING_MAX_AGE:
                    pending_pub_day[aid] = adv["published_day"]
        masks = list(accumulate(changes[:-1], xor))
        cover_masks[pkg] = masks

        s_idx = -1
        for idx in range(n - 1, -1, -1):
            if masks[idx] == 0:
                s_idx = idx
                break
        safe_latest_idx[pkg] = s_idx

        # Smallest index d_idx such that masks[n-1] is a subset of masks[j] for all j >= d_idx.
        # Whenever cur_idx >= d_idx, vers[n-1] strictly dominates all other targets > cur_idx.
        newest_mask = masks[n - 1]
        dom_from = n - 1
        while dom_from > 0 and (newest_mask & masks[dom_from - 1]) == newest_mask:
            dom_from -= 1
        newest_dom_from[pkg] = dom_from

    return (
        advs_by_pkg,
        cover_masks,
        safe_latest_idx,
        newest_dom_from,
        ver_to_idx,
        aid_to_bit,
        pending_pub_day,
    )


def _precompute_advisory_coeffs(day: int, advisories: dict) -> dict[str, tuple[float, float]]:
    """For each advisory, return (a, b) such that
    expected_weight_per_crit(day + dt) = (a + b * _DECAYS[dt]) * overdue_mult(day + dt).
    """
    coeffs: dict[str, tuple[float, float]] = {}
    exp_fn = math.exp
    for aid, adv in advisories.items():
        sev = adv["severity"]
        if sev == 0:
            coeffs[aid] = (0.0, 0.0)
            continue
        exp_day = adv["exploited_day"]
        if exp_day is not None and exp_day <= day:
            coeffs[aid] = (10.0 * sev, 0.0)
            continue
        likelihood = adv["likelihood"]
        if likelihood <= 0:
            coeffs[aid] = (float(sev), 0.0)
            continue
        age = day - adv["published_day"]
        if age >= _MAX_AGE_EXP:
            coeffs[aid] = (float(sev), 0.0)
            continue
        if age < 0:
            age = 0
        p = likelihood * 0.001
        num = p * exp_fn(age * _INV_TAU)
        p_post = num / (1.0 - p + num)
        coeffs[aid] = (float(sev), 9.0 * sev * p_post)
    return coeffs


def _build_w_vec(
    crit: int,
    sum_a: float,
    sum_b: float,
    cliff_a: dict[int, float] | None,
    cliff_b: dict[int, float] | None,
) -> list[float]:
    """Reconstruct exact expected daily weight vector w[0..H-1] in O(H)."""
    c = float(crit)
    decays = _DECAYS
    if not cliff_a:
        ca = c * sum_a
        cb = c * sum_b
        return [ca + cb * d for d in decays]
    cur_a = sum_a
    cur_b = sum_b
    out = [0.0] * _HORIZON
    for dt in range(_HORIZON):
        da = cliff_a.get(dt)
        if da:
            cur_a += da
            cur_b += cliff_b[dt]
        out[dt] = c * (cur_a + cur_b * decays[dt])
    return out


def _earliest_pending_eta(
    day: int,
    residual_mask: int,
    pkg_advs: list[str],
    pending_pub_day: dict[str, int],
) -> int | None:
    earliest_eta: int | None = None
    rem = residual_mask
    while rem:
        lsb = rem & -rem
        bit_i = lsb.bit_length() - 1
        pub = pending_pub_day.get(pkg_advs[bit_i])
        if pub is not None:
            eta = (pub + 2) - day
            if eta < 1:
                eta = 1
            if earliest_eta is None or eta < earliest_eta:
                earliest_eta = eta
        rem ^= lsb
    return earliest_eta


def _aggregate_exposures(
    day: int,
    items: list[tuple[str, int]],
    adv_coeffs: dict[str, tuple[float, float]],
    closed_mask: int | None = None,
    aid_to_bit: dict[str, int] | None = None,
) -> tuple[float, float, dict[int, float] | None, dict[int, float] | None]:
    """O(1)-per-exposure aggregation of (a, b) and sparse overdue cliffs."""
    sum_a = 0.0
    sum_b = 0.0
    cliff_a: dict[int, float] | None = None
    cliff_b: dict[int, float] | None = None
    for aid, fix_by_day in items:
        if closed_mask is not None and not (closed_mask & aid_to_bit[aid]):
            continue
        a, b = adv_coeffs[aid]
        if a == 0.0 and b == 0.0:
            continue
        ov_start = fix_by_day - day + 1
        if ov_start <= 0:
            sum_a += 5.0 * a
            sum_b += 5.0 * b
        elif ov_start >= _HORIZON:
            sum_a += a
            sum_b += b
        else:
            sum_a += a
            sum_b += b
            if cliff_a is None:
                cliff_a = {}
                cliff_b = {}
            cliff_a[ov_start] = cliff_a.get(ov_start, 0.0) + 4.0 * a
            cliff_b[ov_start] = cliff_b.get(ov_start, 0.0) + 4.0 * b
    return sum_a, sum_b, cliff_a, cliff_b


def _rank_masks(masks, aids, coeffs):
    """Net weight closed is installed weight minus target weight, before overdue.

    For a fixed installed mask, each distinct target mask uniquely determines
    (closed, opened). Keep the newest release for each such outcome. Compute
    weight by changes between adjacent masks, not by scanning every advisory.
    """
    previous = weight = 0
    latest = {}
    for idx, mask in enumerate(masks):
        delta = mask ^ previous
        while delta:
            bit = delta & -delta
            severity = coeffs[aids[bit.bit_length() - 1]][0]
            weight += severity if mask & bit else -severity
            delta ^= bit
        latest[mask] = (weight, -idx)
        previous = mask
    return sorted(latest, key=latest.get), latest


def _reference_choice(day, pkg, current, items, releases, advisories, bits, closable):
    """Best section 14 exposure for this pair. Items are sorted by advisory id."""
    best = -1
    chosen = None
    for aid, due in items:
        if not closable & bits[aid]:
            continue
        adv = advisories[aid]
        weight = adv["severity"] * (10 if adv["exploited_day"] is not None else 1)
        if day > due:
            weight *= 5
        if weight > best:
            best, chosen = weight, aid
    if chosen is None:
        return None
    target = first_fix(releases[pkg], current, advisories[chosen]["ranges"])
    return best, chosen, target


def _select_general_target(
    day: int,
    crit: int,
    cur_idx: int,
    vers: list[tuple[int, int, int]],
    masks: list[int],
    pkg_advs: list[str],
    advisories: dict,
    adv_coeffs: dict[str, tuple[float, float]],
    aid_to_bit: dict[str, int],
    pending_pub_day: dict[str, int],
    open_items: list[tuple[str, int]],
    candidates: list[tuple[int, int]],
) -> tuple[tuple[int, int, int] | None, list[float] | None, int | None, float]:
    """Score the bounded shortlist with deployment-specific deadlines."""
    cur_mask = masks[cur_idx]

    gammas = _GAMMAS
    best_val = -1e30
    best_ver: tuple[int, int, int] | None = None
    best_vec: list[float] | None = None
    best_eta: int | None = None

    for m, idx in candidates:
        closed_mask = cur_mask & (~m)

        sum_a, sum_b, cliff_a, cliff_b = _aggregate_exposures(
            day, open_items, adv_coeffs, closed_mask, aid_to_bit
        )

        opened_mask = m & (~cur_mask)
        if opened_mask:
            tmp = opened_mask
            while tmp:
                lsb = tmp & -tmp
                bit_i = lsb.bit_length() - 1
                aid = pkg_advs[bit_i]
                a, b = adv_coeffs[aid]
                if a != 0.0 or b != 0.0:
                    fix_by_day = _fix_by(day, advisories[aid]["severity"])
                    ov_start = fix_by_day - day + 1
                    if ov_start <= 0:
                        sum_a -= 5.0 * a
                        sum_b -= 5.0 * b
                    elif ov_start >= _HORIZON:
                        sum_a -= a
                        sum_b -= b
                    else:
                        sum_a -= a
                        sum_b -= b
                        if cliff_a is None:
                            cliff_a = {}
                            cliff_b = {}
                        cliff_a[ov_start] = cliff_a.get(ov_start, 0.0) - 4.0 * a
                        cliff_b[ov_start] = cliff_b.get(ov_start, 0.0) - 4.0 * b
                tmp ^= lsb

        vec = _build_w_vec(crit, sum_a, sum_b, cliff_a, cliff_b)
        val = 0.0
        for dt in range(_HORIZON):
            val += vec[dt] * gammas[dt]

        if val > best_val or (val == best_val and (best_ver is None or vers[idx] > best_ver)):
            best_val = val
            best_ver = vers[idx]
            best_vec = vec
            best_eta = _earliest_pending_eta(day, m, pkg_advs, pending_pub_day) if pending_pub_day else None

    return best_ver, best_vec, best_eta, best_val


def plan(
    day: int,
    slots: int,
    deployments: dict,
    releases: dict,
    advisories: dict,
    exposures: list,
) -> list[tuple[str, str, tuple[int, int, int]]]:
    """Compute up to `slots` allowed upgrades for `day`, obeying rules 3 and 4."""
    if slots <= 0 or not deployments:
        return []

    dow = day % 7
    (
        advs_by_pkg,
        cover_masks,
        safe_latest_idx,
        newest_dom_from,
        ver_to_idx,
        aid_to_bit,
        pending_pub_day,
    ) = _index_packages(day, releases, advisories)
    adv_coeffs = _precompute_advisory_coeffs(day, advisories)

    # Group open exposures by (deployment_id, package) as list of (advisory_id, fix_by)
    exp_by_pair: dict[tuple[str, str], list[tuple[str, int]]] = defaultdict(list)
    for e in exposures:
        aid = e["advisory_id"]
        exp_by_pair[(e["deployment_id"], advisories[aid]["package"])].append((aid, e["fix_by"]))

    gammas = _GAMMAS
    today_jobs = []
    clean_rates: list[float] = []
    fallback_closers: list[tuple[float, str, str, tuple[int, int, int]]] = []
    ranked = {}
    shortlists = {}
    decisions = {}
    suffixes = {}
    reference = []
    remaining = _EVALUATION_STEPS

    # Budget order must not depend on scan, exposure or dictionary order.
    for (did, pkg), open_items in sorted(exp_by_pair.items()):
        if len(open_items) > 1:
            open_items.sort()
        dep = deployments[did]
        cur_v = dep["packages"].get(pkg)
        if cur_v is None:
            continue
        vers = releases.get(pkg)
        if not vers:
            continue
        cur_idx = ver_to_idx[pkg][cur_v]
        n = len(vers)
        if cur_idx + 1 >= n:
            continue

        windows = dep["windows"]
        in_today = dow in windows
        crit = dep["criticality"]
        s_idx = safe_latest_idx[pkg]

        if s_idx > cur_idx:
            # Fast path 1: newest completely safe version closes 100% of open exposures
            target = vers[s_idx]
            sum_a, sum_b, cliff_a, cliff_b = _aggregate_exposures(day, open_items, adv_coeffs)
            w_vec = _build_w_vec(crit, sum_a, sum_b, cliff_a, cliff_b)
            disc_val = 0.0
            for dt in range(_HORIZON):
                disc_val += w_vec[dt] * gammas[dt]
            pend_eta = None
        elif cur_idx >= newest_dom_from[pkg]:
            # Fast path 2: newest release strictly dominates all intermediate releases
            masks = cover_masks[pkg]
            newest_mask = masks[n - 1]
            cur_mask = masks[cur_idx]
            closed_mask = cur_mask & (~newest_mask)
            if closed_mask == 0:
                continue
            target = vers[n - 1]
            sum_a, sum_b, cliff_a, cliff_b = _aggregate_exposures(
                day, open_items, adv_coeffs, closed_mask, aid_to_bit
            )
            w_vec = _build_w_vec(crit, sum_a, sum_b, cliff_a, cliff_b)
            disc_val = 0.0
            for dt in range(_HORIZON):
                disc_val += w_vec[dt] * gammas[dt]
            pend_eta = _earliest_pending_eta(
                day, newest_mask, advs_by_pkg.get(pkg, ()), pending_pub_day
            )
        else:
            masks = cover_masks[pkg]
            key = pkg, cur_idx
            if remaining and key not in shortlists:
                if pkg not in ranked:
                    ranked[pkg] = _rank_masks(masks, advs_by_pkg[pkg], adv_coeffs)
                order, latest = ranked[pkg]
                options = []
                for mask in order:
                    remaining -= 1
                    idx = -latest[mask][1]
                    if idx > cur_idx and masks[cur_idx] & ~mask:
                        options.append((mask, idx))
                    if len(options) == _CANDIDATES or not remaining:
                        break
                shortlists[key] = options

            if remaining:
                options = shortlists[key]
                if not options:
                    continue
                decision = key, crit, tuple(open_items)
                if decision not in decisions:
                    # Charge the horizon and an upper bound on advisory visits.
                    steps = len(options) * (_HORIZON + len(open_items) + len(advs_by_pkg[pkg]))
                    remaining = max(0, remaining - steps)
                    if remaining:
                        decisions[decision] = _select_general_target(
                            day, crit, cur_idx, vers, masks, advs_by_pkg[pkg], advisories,
                            adv_coeffs, aid_to_bit, pending_pub_day, open_items, options,
                        )
            if not remaining:
                if in_today:
                    # A bit in the suffix intersection is affected at every
                    # newer release. All other currently set bits are closable.
                    if pkg not in suffixes:
                        suffix = masks.copy()
                        for j in range(n - 2, -1, -1):
                            suffix[j] &= suffix[j + 1]
                        suffixes[pkg] = suffix
                    closable = masks[cur_idx] & ~suffixes[pkg][cur_idx + 1]
                    if closable:
                        choice = _reference_choice(day, pkg, cur_v, open_items, releases,
                                                   advisories, aid_to_bit, closable)
                        if choice:
                            weight, aid, target = choice
                            reference.append((-crit * weight, did, aid, pkg, target))
                continue
            target, w_vec, pend_eta, disc_val = decisions[decision]
            if target is None or w_vec is None:
                continue

        if disc_val <= 0.0:
            if in_today:
                fallback_closers.append((disc_val, did, pkg, target))
            continue

        if pend_eta is None:
            r7 = (
                w_vec[0] + w_vec[1] + w_vec[2] + w_vec[3] + w_vec[4] + w_vec[5] + w_vec[6]
            ) / 7.0
            clean_rates.append(r7)

        if in_today:
            today_jobs.append((did, pkg, target, w_vec, windows, pend_eta))

    # Calibrate steady-state marginal daily shadow price `lam` from fleet backlog.
    cap_idx = max(
        slots,
        int(round(_WEEK_SLOTS_MULT * slots)),
        min(slots * 12, len(deployments)),
    )
    if len(clean_rates) > cap_idx:
        clean_rates.sort(reverse=True)
        lam = clean_rates[cap_idx]
    else:
        lam = 0.0

    # Score today's eligible reactive upgrades via unified discounted deferral Bellman objective
    scored_today: list[tuple[float, str, str, tuple[int, int, int]]] = []
    for did, pkg, target, w_vec, windows, pend_eta in today_jobs:
        win_set = set(windows)
        if pend_eta is not None:
            t_merge = _HORIZON
            for t in range(pend_eta, _HORIZON + 1):
                if t == _HORIZON or ((dow + t) % 7) in win_set:
                    t_merge = t
                    break
            best_defer = 1e30
            cum = 0.0
            for t in range(1, _HORIZON + 1):
                w_s = w_vec[t - 1] if (t - 1) < t_merge else 0.0
                cum += (w_s - lam) * gammas[t - 1]
                if t == _HORIZON or ((dow + t) % 7) in win_set:
                    if cum < best_defer:
                        best_defer = cum
            scored_today.append((best_defer, did, pkg, target))
        else:
            best_defer = 1e30
            cum = 0.0
            for t in range(1, _HORIZON + 1):
                cum += (w_vec[t - 1] - lam) * gammas[t - 1]
                if t == _HORIZON or ((dow + t) % 7) in win_set:
                    if cum < best_defer:
                        best_defer = cum
            scored_today.append((best_defer, did, pkg, target))

    scored_today.sort(key=lambda x: (-x[0], x[1], x[2]))
    selected: list[tuple[str, str, tuple[int, int, int]]] = []
    used: set[tuple[str, str]] = set()
    for _, did, pkg, target in scored_today:
        pair = (did, pkg)
        if pair in used:
            continue
        used.add(pair)
        selected.append((did, pkg, target))
        if len(selected) == slots:
            return selected

    # Rule 4 guarantee: never leave slots unused while any allowed upgrade closes an open exposure
    if len(selected) < slots and fallback_closers:
        fallback_closers.sort(key=lambda x: (-x[0], x[1], x[2]))
        for _, did, pkg, target in fallback_closers:
            pair = (did, pkg)
            if pair in used:
                continue
            used.add(pair)
            selected.append((did, pkg, target))
            if len(selected) == slots:
                return selected

    for _, did, _, pkg, target in sorted(reference):
        used.add((did, pkg))
        selected.append((did, pkg, target))
        if len(selected) == slots:
            return selected

    # Proactive hygiene on remaining spare slots: advance stale packages to the newest
    # completely safe release (zero open exposures introduced), prioritizing critical,
    # infrequent-window deployments and widely installed packages. Only run when the
    # feed has published at least one bounded-fix advisory and only target packages
    # whose newest release is itself completely safe.
    if len(selected) < slots and any(
        hi is not None for adv in advisories.values() for _, hi in adv["ranges"]
    ):
        pkg_installs: dict[str, int] = defaultdict(int)
        for dep in deployments.values():
            for pkg in dep["packages"]:
                pkg_installs[pkg] += 1

        proactive: list[tuple[int, str, str, tuple[int, int, int]]] = []
        for did, dep in deployments.items():
            windows = dep["windows"]
            if dow not in windows:
                continue
            crit = dep["criticality"]
            wait = 7
            for w in windows:
                d = (w - dow) % 7
                if d == 0:
                    d = 7
                if d < wait:
                    wait = d
            for pkg, cur_v in dep["packages"].items():
                pair = (did, pkg)
                if pair in used or pair in exp_by_pair:
                    continue
                vers = releases.get(pkg)
                if not vers:
                    continue
                s_idx = safe_latest_idx.get(pkg, -1)
                if s_idx != len(vers) - 1:
                    continue
                cur_idx = ver_to_idx[pkg][cur_v]
                if s_idx <= cur_idx:
                    continue
                score = crit * wait * pkg_installs[pkg] * (s_idx - cur_idx)
                proactive.append((score, did, pkg, vers[s_idx]))

        if proactive:
            proactive.sort(key=lambda x: (-x[0], x[1], x[2]))
            for _, did, pkg, target in proactive:
                used.add((did, pkg))
                selected.append((did, pkg, target))
                if len(selected) == slots:
                    break

    return selected
