"""Optimized Stage 2 slot-sharing patch planner.

Principles:
1. Ecosystem-aware slot sharing & fleet-wide batch consolidation:
   Each `plain` upgrade consumes 1 slot; all upgrades of a `wren`, `heron`, or
   `crane` package to the same version share 1 slot across any number of
   deployments. Candidate shared batches are scored on the exact same 1-slot
   shadow-price currency as `plain` upgrades using a facility-location deferral
   objective over the whole fleet's open exposures (both today-eligible `B_0`
   and future-windowed `B_other`):
       Score(B) = [C_defer(B_0 U B_other) - C_defer(B_other)] - mu_0
   When `B_other` will already require a slot on a future day, today's daily
   deployments automatically consolidate onto that future slot instead of
   burning an extra slot today.
2. Free (0-slot) piggybacking:
   Once a non-`plain` `(ecosystem, package, version)` slot is paid for, every
   other eligible (windowed, unfrozen) deployment running an older version joins
   at zero additional slot cost if it closes an open exposure with non-negative
   net value, or if it is stale/unexposed and the target is the newest
   completely safe release (guarded on bounded fixes existing).
3. Target-version dominance & bounded adversarial complexity:
   Exact per-(ecosystem, package) merged-interval XOR prefix bitmasks identify
   newest-safe and newest-dominant targets in O(1) per pair, handling yanked
   installed versions via `bisect_right` without assuming the installed key is
   present in active `releases`. On complex crossing-range packages, distinct
   target masks are ranked in O(versions) and evaluated within a deterministic
   step budget, falling back to amended §14 (`first_fix` + suffix-AND closable
   mask) when exhausted.
4. Multi-day risk forecasting & strict Rule 3 / Rule 4 compliance:
   Models exact 5x overdue cliffs, Bayesian posterior exploit hazard, and
   pending-fix deferral merge; skips frozen deployments and yanked releases;
   guarantees zero Rule 3/4 violations and spare-slot hygiene gated on bounded
   fixes and safe latest releases.

Stateless, deterministic, order-invariant, read-only on inputs, stdlib only.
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
_CAP_SLOTS_MULT = 4.0
_CANDIDATES = 4
_EVALUATION_STEPS = 60_000

_GAMMAS = tuple(_DISCOUNT ** dt for dt in range(_HORIZON))
_SUM_GAMMAS = sum(_GAMMAS)
_DECAYS = tuple(1.0 - math.exp(-dt / _TAU) for dt in range(_HORIZON))
_SUM_GAMMA_DECAYS = sum(_GAMMAS[dt] * _DECAYS[dt] for dt in range(_HORIZON))
_MEAN_DECAY_7 = sum(_DECAYS[:7]) / 7.0
_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def _fix_by(opened_day: int, severity: int) -> int:
    for floor, days in _BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180


def _index_packages(day: int, releases: dict, advisories: dict):
    """Build per-(eco, pkg) release keys/texts, advisory bitmasks, newest safe indices,
    newest-dominance suffixes, and imminent pending-fix publication days."""
    advs_by_ep: dict[tuple[str, str], list[str]] = defaultdict(list)
    for aid in sorted(advisories):
        adv = advisories[aid]
        advs_by_ep[(adv["ecosystem"], adv["package"])].append(aid)

    keys_by_ep: dict[tuple[str, str], list] = {}
    texts_by_ep: dict[tuple[str, str], list[str]] = {}
    cover_masks: dict[tuple[str, str], list[int]] = {}
    safe_latest_idx: dict[tuple[str, str], int] = {}
    newest_dom_from: dict[tuple[str, str], int] = {}
    aid_to_bit: dict[str, int] = {}
    pending_pub_day: dict[str, int] = {}

    for ep, rels in releases.items():
        n = len(rels)
        if not n:
            keys_by_ep[ep] = []
            texts_by_ep[ep] = []
            cover_masks[ep] = []
            safe_latest_idx[ep] = -1
            newest_dom_from[ep] = 0
            continue
        keys = [k for k, _ in rels]
        texts = [t for _, t in rels]
        keys_by_ep[ep] = keys
        texts_by_ep[ep] = texts

        changes = [0] * (n + 1)
        ep_advs = advs_by_ep.get(ep)
        newest = keys[-1]
        if ep_advs:
            for bit_i, aid in enumerate(ep_advs):
                bit = 1 << bit_i
                aid_to_bit[aid] = bit
                adv = advisories[aid]
                pending = False
                intervals = []
                for lo, hi in adv["ranges"]:
                    i0 = 0 if lo is None else bisect.bisect_left(keys, lo)
                    i1 = n if hi is None else bisect.bisect_left(keys, hi)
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
        cover_masks[ep] = masks

        s_idx = -1
        for idx in range(n - 1, -1, -1):
            if masks[idx] == 0:
                s_idx = idx
                break
        safe_latest_idx[ep] = s_idx

        newest_mask = masks[n - 1]
        dom_from = n - 1
        while dom_from > 0 and (newest_mask & masks[dom_from - 1]) == newest_mask:
            dom_from -= 1
        newest_dom_from[ep] = dom_from

    return (
        advs_by_ep,
        keys_by_ep,
        texts_by_ep,
        cover_masks,
        safe_latest_idx,
        newest_dom_from,
        aid_to_bit,
        pending_pub_day,
    )


def _precompute_advisory_coeffs(day: int, advisories: dict) -> dict[str, tuple[float, float]]:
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


def _build_w_vec_and_stats(
    crit: int,
    sum_a: float,
    sum_b: float,
    cliff_a: dict[int, float] | None,
    cliff_b: dict[int, float] | None,
) -> tuple[list[float], float, float]:
    """Return (w_vec[0..H-1], disc_val, r7) using O(1) closed form when no cliffs exist."""
    c = float(crit)
    decays = _DECAYS
    if not cliff_a:
        ca = c * sum_a
        cb = c * sum_b
        vec = [ca + cb * d for d in decays]
        disc_val = ca * _SUM_GAMMAS + cb * _SUM_GAMMA_DECAYS
        r7 = ca + cb * _MEAN_DECAY_7
        return vec, disc_val, r7
    gammas = _GAMMAS
    cur_a = sum_a
    cur_b = sum_b
    vec = [0.0] * _HORIZON
    disc_val = 0.0
    for dt in range(_HORIZON):
        da = cliff_a.get(dt)
        if da:
            cur_a += da
            cur_b += cliff_b[dt]
        w = c * (cur_a + cur_b * decays[dt])
        vec[dt] = w
        disc_val += w * gammas[dt]
    r7 = (vec[0] + vec[1] + vec[2] + vec[3] + vec[4] + vec[5] + vec[6]) / 7.0
    return vec, disc_val, r7


def _earliest_pending_eta(
    day: int,
    residual_mask: int,
    ep_advs: list[str],
    pending_pub_day: dict[str, int],
) -> int | None:
    earliest_eta: int | None = None
    rem = residual_mask
    while rem:
        lsb = rem & -rem
        pub = pending_pub_day.get(ep_advs[lsb.bit_length() - 1])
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


def _pair_stats_for_target(
    day: int,
    crit: int,
    cur_mask: int,
    t_mask: int,
    ep_advs: list[str],
    advisories: dict,
    adv_coeffs: dict[str, tuple[float, float]],
    aid_to_bit: dict[str, int],
    open_items: list[tuple[str, int]],
) -> tuple[list[float], float, float]:
    closed_mask = cur_mask & (~t_mask)
    sum_a, sum_b, cliff_a, cliff_b = _aggregate_exposures(
        day, open_items, adv_coeffs, closed_mask, aid_to_bit
    )
    opened_mask = t_mask & (~cur_mask)
    if opened_mask:
        tmp = opened_mask
        while tmp:
            lsb = tmp & -tmp
            aid = ep_advs[lsb.bit_length() - 1]
            a, b = adv_coeffs[aid]
            if a != 0.0 or b != 0.0:
                ov_start = _fix_by(day, advisories[aid]["severity"]) - day + 1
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
    return _build_w_vec_and_stats(crit, sum_a, sum_b, cliff_a, cliff_b)


def _rank_masks(masks: list[int], aids: list[str], coeffs: dict):
    previous = 0
    weight = 0.0
    latest: dict[int, tuple[float, int]] = {}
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


def _reference_choice(day, cur_key, items, keys, texts, advisories, bits, closable):
    """Amended §14 single-exposure fallback for a pair. Items are sorted by advisory id."""
    best = -1
    chosen = None
    for aid, due in items:
        if not (closable & bits[aid]):
            continue
        adv = advisories[aid]
        weight = adv["severity"] * (
            10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day) else 1
        )
        if day > due:
            weight *= 5
        if weight > best:
            best, chosen = weight, aid
    if chosen is None:
        return None
    t_key = first_fix(keys, cur_key, advisories[chosen]["ranges"])
    if t_key is None:
        return None
    idx = bisect.bisect_left(keys, t_key)
    return best, chosen, t_key, texts[idx]


def _score_plain_defer(
    dow: int,
    w_vec: list[float],
    win_mask: int,
    pend_eta: int | None,
    lam: float,
) -> float:
    gammas = _GAMMAS
    if pend_eta is not None:
        t_merge = _HORIZON
        for t in range(pend_eta, _HORIZON + 1):
            if t == _HORIZON or (win_mask & (1 << ((dow + t) % 7))):
                t_merge = t
                break
        best_defer = 1e30
        cum = 0.0
        for t in range(1, _HORIZON + 1):
            w_s = w_vec[t - 1] if (t - 1) < t_merge else 0.0
            cum += (w_s - lam) * gammas[t - 1]
            if t == _HORIZON or (win_mask & (1 << ((dow + t) % 7))):
                if cum < best_defer:
                    best_defer = cum
        return best_defer
    best_defer = 1e30
    cum = 0.0
    for t in range(1, _HORIZON + 1):
        cum += (w_vec[t - 1] - lam) * gammas[t - 1]
        if t == _HORIZON or (win_mask & (1 << ((dow + t) % 7))):
            if cum < best_defer:
                best_defer = cum
    return best_defer


def _min_future_cost(
    dow: int,
    members: list[tuple[list[float], int]],
    pend_eta: int | None,
    mu0: float,
) -> float:
    """Minimum future deferral cost over days t in 1..H-1 for a shared-slot cohort."""
    if not members:
        return 0.0
    by_win: dict[int, list[float]] = {}
    for w_vec, win_mask in members:
        acc = by_win.get(win_mask)
        if acc is None:
            by_win[win_mask] = list(w_vec)
        else:
            for dt in range(_HORIZON):
                acc[dt] += w_vec[dt]

    gammas = _GAMMAS
    groups: list[tuple[int, list[float]]] = []
    for win_mask in sorted(by_win):
        w_sum = by_win[win_mask]
        if pend_eta is not None:
            t_merge = _HORIZON
            for t in range(pend_eta, _HORIZON + 1):
                if t == _HORIZON or (win_mask & (1 << ((dow + t) % 7))):
                    t_merge = t
                    break
        else:
            t_merge = _HORIZON
        pref = [0.0] * (_HORIZON + 1)
        acc = 0.0
        for t in range(1, _HORIZON + 1):
            if (t - 1) < t_merge:
                acc += w_sum[t - 1] * gammas[t - 1]
            pref[t] = acc
        groups.append((win_mask, pref))

    if mu0 <= 0.0:
        early = 0.0
        for win_mask, pref in groups:
            tf = _HORIZON
            for t in range(1, 8):
                if win_mask & (1 << ((dow + t) % 7)):
                    tf = t
                    break
            early += pref[tf]
        return early

    cur_loss = [pref[_HORIZON] for _, pref in groups]
    total_loss = sum(cur_loss)
    best_cost = total_loss
    chosen_slot_cost = 0.0
    used_days = 0
    while True:
        best_t = -1
        best_net = 0.0
        for t in range(1, _HORIZON):
            bit_t = 1 << t
            if used_days & bit_t:
                continue
            day_bit = 1 << ((dow + t) % 7)
            savings = 0.0
            for gi, (win_mask, pref) in enumerate(groups):
                if win_mask & day_bit:
                    diff = cur_loss[gi] - pref[t]
                    if diff > 0.0:
                        savings += diff
            net = savings - mu0 * gammas[t]
            if net > best_net:
                best_net = net
                best_t = t
        if best_t < 0:
            break
        used_days |= 1 << best_t
        day_bit = 1 << ((dow + best_t) % 7)
        chosen_slot_cost += mu0 * gammas[best_t]
        for gi, (win_mask, pref) in enumerate(groups):
            if win_mask & day_bit and pref[best_t] < cur_loss[gi]:
                total_loss -= cur_loss[gi] - pref[best_t]
                cur_loss[gi] = pref[best_t]
        cand = total_loss + chosen_slot_cost
        if cand < best_cost:
            best_cost = cand
    return best_cost


def _score_batch_defer(
    dow: int,
    today_mems: list[tuple[list[float], int]],
    other_mems: list[tuple[list[float], int]],
    pend_eta: int | None,
    lam: float,
    mu0: float,
) -> float:
    """Fleet-consolidated marginal value of spending 1 slot today on a shared batch."""
    if not other_mems:
        if len(today_mems) == 1:
            return _score_plain_defer(dow, today_mems[0][0], today_mems[0][1], pend_eta, lam)
        return _min_future_cost(dow, today_mems, pend_eta, mu0) - mu0
    c_both = _min_future_cost(dow, today_mems + other_mems, pend_eta, mu0)
    c_other = _min_future_cost(dow, other_mems, pend_eta, mu0)
    return (c_both - c_other) - mu0


def plan(
    day: int,
    slots: int,
    deployments: dict,
    releases: dict,
    advisories: dict,
    exposures: list,
) -> list[tuple[str, str, str, str]]:
    """Compute allowed Stage 2 upgrades taking <= slots slots, obeying rules 3 and 4."""
    if slots <= 0 or not deployments:
        return []

    dow = day % 7
    (
        advs_by_ep,
        keys_by_ep,
        texts_by_ep,
        cover_masks,
        safe_latest_idx,
        newest_dom_from,
        aid_to_bit,
        pending_pub_day,
    ) = _index_packages(day, releases, advisories)
    adv_coeffs = _precompute_advisory_coeffs(day, advisories)
    adv_ep = {aid: (adv["ecosystem"], adv["package"]) for aid, adv in advisories.items()}

    dep_win_mask: dict[str, int] = {}
    dep_eligible: dict[str, bool] = {}
    for did, dep in deployments.items():
        wm = 0
        for w in dep["windows"]:
            wm |= 1 << w
        dep_win_mask[did] = wm
        dep_eligible[did] = (not dep["frozen"]) and bool(wm & (1 << dow))

    exp_by_pair: dict[tuple[str, tuple[str, str]], list[tuple[str, int]]] = defaultdict(list)
    for e in exposures:
        aid = e["advisory_id"]
        exp_by_pair[(e["deployment_id"], adv_ep[aid])].append((aid, e["fix_by"]))

    plain_today_jobs = []
    shared_exposed_today: dict[tuple[str, str], list[tuple]] = defaultdict(list)
    shared_other: dict[tuple[tuple[str, str], int], list[tuple[list[float], int]]] = defaultdict(list)
    clean_rates: list[float] = []
    shared_fleet_clean: dict[tuple[str, str], list[tuple[int, float]]] = defaultdict(list)

    fallback_closers: list[tuple[float, str, tuple[str, str], int]] = []
    ranked: dict[tuple[str, str], tuple] = {}
    plain_shortlists: dict[tuple[tuple[str, str], int, int], list[tuple[int, int]]] = {}
    plain_decisions: dict = {}
    suffixes: dict[tuple[str, str], list[int]] = {}
    reference = []
    remaining = _EVALUATION_STEPS

    def _get_suffix(ep: tuple[str, str]) -> list[int]:
        suf = suffixes.get(ep)
        if suf is None:
            ms = cover_masks[ep]
            suf = ms.copy()
            for j in range(len(suf) - 2, -1, -1):
                suf[j] &= suf[j + 1]
            suffixes[ep] = suf
        return suf

    # Iterate in canonical sorted order so budget & float sums are completely order-invariant.
    for (did, ep), open_items in sorted(exp_by_pair.items()):
        if len(open_items) > 1:
            open_items.sort()
        dep = deployments[did]
        cur_key = dep["packages"].get(ep)
        if cur_key is None:
            continue
        keys = keys_by_ep.get(ep)
        if not keys:
            continue
        n = len(keys)
        next_idx = bisect.bisect_right(keys, cur_key)
        if next_idx >= n:
            continue

        eco = ep[0]
        in_today = dep_eligible[did]
        crit = dep["criticality"]
        win_mask = dep_win_mask[did]
        s_idx = safe_latest_idx[ep]
        masks = cover_masks[ep]

        if eco != "plain":
            if s_idx >= next_idx:
                sum_a, sum_b, cliff_a, cliff_b = _aggregate_exposures(day, open_items, adv_coeffs)
                w_vec, disc_val, r7 = _build_w_vec_and_stats(crit, sum_a, sum_b, cliff_a, cliff_b)
                if r7 > 0.0:
                    shared_fleet_clean[ep].append((win_mask, r7))
                if in_today:
                    shared_exposed_today[ep].append(
                        (did, cur_key, next_idx, 0, crit, win_mask, open_items, s_idx, w_vec, disc_val)
                    )
                elif disc_val > 0.0 and not dep["frozen"]:
                    shared_other[(ep, s_idx)].append((w_vec, win_mask))
            elif next_idx >= newest_dom_from[ep]:
                cur_mask = 0
                for aid, _ in open_items:
                    cur_mask |= aid_to_bit[aid]
                newest_mask = masks[n - 1]
                if (cur_mask & (~newest_mask)) == 0:
                    continue
                ep_advs = advs_by_ep.get(ep, ())
                w_vec, disc_val, r7 = _pair_stats_for_target(
                    day, crit, cur_mask, newest_mask, ep_advs, advisories, adv_coeffs, aid_to_bit, open_items
                )
                pend_eta = (
                    _earliest_pending_eta(day, newest_mask, ep_advs, pending_pub_day)
                    if pending_pub_day else None
                )
                if pend_eta is None and disc_val > 0.0:
                    shared_fleet_clean[ep].append((win_mask, r7))
                if in_today:
                    shared_exposed_today[ep].append(
                        (did, cur_key, next_idx, cur_mask, crit, win_mask, open_items, n - 1, w_vec, disc_val)
                    )
                elif disc_val > 0.0 and not dep["frozen"]:
                    shared_other[(ep, n - 1)].append((w_vec, win_mask))
            else:
                if in_today:
                    cur_mask = 0
                    for aid, _ in open_items:
                        cur_mask |= aid_to_bit[aid]
                    shared_exposed_today[ep].append(
                        (did, cur_key, next_idx, cur_mask, crit, win_mask, open_items, -1, None, 0.0)
                    )
            continue

        # --- Plain ecosystem (1 slot per upgrade) ---
        if s_idx >= next_idx:
            t_idx = s_idx
            sum_a, sum_b, cliff_a, cliff_b = _aggregate_exposures(day, open_items, adv_coeffs)
            w_vec, disc_val, r7 = _build_w_vec_and_stats(crit, sum_a, sum_b, cliff_a, cliff_b)
            pend_eta = None
        elif next_idx >= newest_dom_from[ep]:
            cur_mask = 0
            for aid, _ in open_items:
                cur_mask |= aid_to_bit[aid]
            newest_mask = masks[n - 1]
            if (cur_mask & (~newest_mask)) == 0:
                continue
            t_idx = n - 1
            ep_advs = advs_by_ep.get(ep, ())
            w_vec, disc_val, r7 = _pair_stats_for_target(
                day, crit, cur_mask, newest_mask, ep_advs, advisories, adv_coeffs, aid_to_bit, open_items
            )
            pend_eta = (
                _earliest_pending_eta(day, newest_mask, ep_advs, pending_pub_day)
                if pending_pub_day else None
            )
        else:
            cur_mask = 0
            for aid, _ in open_items:
                cur_mask |= aid_to_bit[aid]
            skey = (ep, next_idx, cur_mask)
            if remaining and skey not in plain_shortlists:
                if ep not in ranked:
                    ranked[ep] = _rank_masks(masks, advs_by_ep[ep], adv_coeffs)
                order, latest = ranked[ep]
                options = []
                for mask in order:
                    remaining -= 1
                    idx = -latest[mask][1]
                    if idx >= next_idx and (cur_mask & (~mask)):
                        options.append((mask, idx))
                    if len(options) == _CANDIDATES or not remaining:
                        break
                plain_shortlists[skey] = options

            if remaining:
                options = plain_shortlists[skey]
                if not options:
                    continue
                dkey = (skey, crit, tuple(open_items))
                if dkey not in plain_decisions:
                    steps = len(options) * (_HORIZON + len(open_items) + len(advs_by_ep[ep]))
                    remaining = max(0, remaining - steps)
                    if remaining:
                        best_val = -1e30
                        best_idx = -1
                        best_vec = None
                        best_r7 = 0.0
                        best_eta = None
                        ep_advs = advs_by_ep[ep]
                        for m, idx in options:
                            vec, val, vr7 = _pair_stats_for_target(
                                day, crit, cur_mask, m, ep_advs, advisories, adv_coeffs, aid_to_bit, open_items
                            )
                            if val > best_val or (val == best_val and idx > best_idx):
                                best_val = val
                                best_idx = idx
                                best_vec = vec
                                best_r7 = vr7
                                best_eta = (
                                    _earliest_pending_eta(day, m, ep_advs, pending_pub_day)
                                    if pending_pub_day else None
                                )
                        plain_decisions[dkey] = (best_idx, best_vec, best_eta, best_val, best_r7)
            if not remaining:
                if in_today:
                    closable = cur_mask & (~_get_suffix(ep)[next_idx])
                    if closable:
                        choice = _reference_choice(
                            day, cur_key, open_items, keys, texts_by_ep[ep], advisories, aid_to_bit, closable
                        )
                        if choice:
                            weight, aid, t_key, t_text = choice
                            reference.append((-crit * weight, did, aid, ep, t_key, t_text))
                continue
            t_idx, w_vec, pend_eta, disc_val, r7 = plain_decisions[dkey]
            if t_idx < 0 or w_vec is None:
                continue

        if disc_val <= 0.0:
            if in_today:
                fallback_closers.append((disc_val, did, ep, t_idx))
            continue

        if pend_eta is None:
            clean_rates.append(r7)

        if in_today:
            plain_today_jobs.append((did, ep, t_idx, w_vec, win_mask, pend_eta))

    # Convert shared-ecosystem fleet exposure into weekly slot-units via greedy 7-day set cover
    for ep in sorted(shared_fleet_clean):
        rem_items = list(shared_fleet_clean[ep])
        while rem_items:
            best_d = -1
            best_sum = -1.0
            for d in range(7):
                bit = 1 << d
                s = 0.0
                for wm, r7 in rem_items:
                    if wm & bit:
                        s += r7
                if s > best_sum:
                    best_sum = s
                    best_d = d
            if best_sum <= 0.0:
                break
            clean_rates.append(best_sum)
            bit = 1 << best_d
            rem_items = [(wm, r7) for wm, r7 in rem_items if not (wm & bit)]

    # Calibrate steady-state marginal daily shadow price `lam` in slot-unit space
    cap_idx = max(slots, int(round(_CAP_SLOTS_MULT * slots)))
    if len(clean_rates) > cap_idx:
        clean_rates.sort(reverse=True)
        lam = clean_rates[cap_idx]
    else:
        lam = 0.0
    mu0 = lam * _SUM_GAMMAS if lam > 0.0 else 0.0

    # Build candidate shared batches (ep, t_idx) -> [(did, w_vec, win_mask, disc_val)]
    shared_batches: dict[tuple[tuple[str, str], int], list[tuple[str, list[float], int, float]]] = {}
    shared_batch_eta: dict[tuple[tuple[str, str], int], int | None] = {}

    for ep, entries in sorted(shared_exposed_today.items()):
        keys = keys_by_ep[ep]
        texts = texts_by_ep[ep]
        masks = cover_masks[ep]
        n = len(keys)
        s_idx = safe_latest_idx[ep]
        ep_advs = advs_by_ep.get(ep, ())

        all_fast = all(e[7] >= 0 for e in entries)
        if all_fast:
            by_t: dict[int, list] = defaultdict(list)
            for did, cur_key, next_idx, cur_mask, crit, win_mask, open_items, t_idx, w_vec, disc_val in entries:
                if disc_val > 0.0:
                    by_t[t_idx].append((did, w_vec, win_mask, disc_val))
                else:
                    fallback_closers.append((disc_val, did, ep, t_idx))
            for t_idx, mems in by_t.items():
                shared_batches[(ep, t_idx)] = mems
                t_mask = masks[t_idx]
                shared_batch_eta[(ep, t_idx)] = (
                    _earliest_pending_eta(day, t_mask, ep_advs, pending_pub_day)
                    if (t_mask and pending_pub_day) else None
                )
            continue

        # General path for shared package with crossing ranges / incomparable versions
        if remaining:
            if ep not in ranked:
                ranked[ep] = _rank_masks(masks, ep_advs, adv_coeffs)
            order, latest = ranked[ep]
            cand_indices: list[int] = []
            seen_idx: set[int] = set()
            if s_idx >= 0:
                cand_indices.append(s_idx)
                seen_idx.add(s_idx)
            for mask in order:
                remaining -= 1
                idx = -latest[mask][1]
                if idx not in seen_idx:
                    cand_indices.append(idx)
                    seen_idx.add(idx)
                if len(cand_indices) >= _CANDIDATES or not remaining:
                    break
            if (n - 1) not in seen_idx:
                cand_indices.append(n - 1)

            steps = len(cand_indices) * len(entries) * (_HORIZON + len(ep_advs))
            if steps <= remaining:
                remaining -= steps
                covered_dids: set[str] = set()
                for t_idx in cand_indices:
                    t_mask = masks[t_idx]
                    mems = []
                    for did, cur_key, next_idx, cur_mask, crit, win_mask, open_items, fast_t, fast_w, fast_d in entries:
                        if next_idx > t_idx:
                            continue
                        if fast_t >= 0 and cur_mask == 0:
                            # Fast-path entry had s_idx >= next_idx; compute cur_mask lazily if needed
                            cm = 0
                            for aid, _ in open_items:
                                cm |= aid_to_bit[aid]
                        else:
                            cm = cur_mask
                        if (cm & (~t_mask)) == 0:
                            continue
                        covered_dids.add(did)
                        if fast_t == t_idx and fast_w is not None:
                            w_vec, disc_val = fast_w, fast_d
                        else:
                            w_vec, disc_val, _ = _pair_stats_for_target(
                                day, crit, cm, t_mask, ep_advs, advisories, adv_coeffs, aid_to_bit, open_items
                            )
                        if disc_val > 0.0:
                            mems.append((did, w_vec, win_mask, disc_val))
                        else:
                            fallback_closers.append((disc_val, did, ep, t_idx))
                    if mems:
                        shared_batches[(ep, t_idx)] = mems
                        shared_batch_eta[(ep, t_idx)] = (
                            _earliest_pending_eta(day, t_mask, ep_advs, pending_pub_day)
                            if (t_mask and pending_pub_day) else None
                        )
                # Rule 4 closure: any deployment not closed by any shortlisted target falls back to reference
                if len(covered_dids) < len(entries):
                    suf = _get_suffix(ep)
                    for did, cur_key, next_idx, cur_mask, crit, win_mask, open_items, _, _, _ in entries:
                        if did in covered_dids:
                            continue
                        cm = cur_mask
                        if cm == 0:
                            for aid, _ in open_items:
                                cm |= aid_to_bit[aid]
                        closable = cm & (~suf[next_idx])
                        if closable:
                            choice = _reference_choice(
                                day, cur_key, open_items, keys, texts, advisories, aid_to_bit, closable
                            )
                            if choice:
                                weight, aid, t_key, t_text = choice
                                reference.append((-crit * weight, did, aid, ep, t_key, t_text))
                continue
            remaining = 0

        # Budget exhausted -> amended §14 fallback for this shared package
        suf = _get_suffix(ep)
        for did, cur_key, next_idx, cur_mask, crit, win_mask, open_items, _, _, _ in entries:
            cm = cur_mask
            if cm == 0:
                for aid, _ in open_items:
                    cm |= aid_to_bit[aid]
            closable = cm & (~suf[next_idx])
            if closable:
                choice = _reference_choice(
                    day, cur_key, open_items, keys, texts, advisories, aid_to_bit, closable
                )
                if choice:
                    weight, aid, t_key, t_text = choice
                    reference.append((-crit * weight, did, aid, ep, t_key, t_text))

    # Score all 1-slot actions (plain upgrades + shared batches) on the unified shadow-price scale
    actions = []
    for did, ep, t_idx, w_vec, win_mask, pend_eta in plain_today_jobs:
        sc = _score_plain_defer(dow, w_vec, win_mask, pend_eta, lam)
        actions.append((sc, 1, (did, ep[0], ep[1], t_idx), (did, ep, t_idx)))

    for (ep, t_idx), mems in shared_batches.items():
        pend_eta = shared_batch_eta[(ep, t_idx)]
        today_m = [(w, wm) for _, w, wm, _ in mems]
        other_m = shared_other.get((ep, t_idx), ())
        sc = _score_batch_defer(dow, today_m, other_m, pend_eta, lam, mu0)
        actions.append((sc, 0, ("", ep[0], ep[1], t_idx), (ep, t_idx, mems)))

    actions.sort(key=lambda x: (-x[0], x[1], x[2]))

    selected: list[tuple[str, str, str, str]] = []
    used_pairs: set[tuple[str, tuple[str, str]]] = set()
    used_shared_slots: dict[tuple[str, str], list[int]] = defaultdict(list)
    used_slots = 0

    has_bounded_fix = any(
        hi is not None for adv in advisories.values() for _, hi in adv["ranges"]
    )

    eligible_deps_by_ep: dict[tuple[str, str], list[tuple[str, object]]] = defaultdict(list)
    for did in sorted(deployments):
        if not dep_eligible[did]:
            continue
        for ep, cur_key in deployments[did]["packages"].items():
            if ep[0] != "plain":
                eligible_deps_by_ep[ep].append((did, cur_key))

    def _piggyback_shared(ep: tuple[str, str], t_idx: int) -> None:
        """Add free (0-slot) upgrades to an already-paid non-plain (ep, t_idx)."""
        keys = keys_by_ep[ep]
        t_key = keys[t_idx]
        t_text = texts_by_ep[ep][t_idx]
        t_mask = cover_masks[ep][t_idx]
        safe_latest = t_mask == 0 and t_idx == len(keys) - 1 and has_bounded_fix
        eco, pkg = ep
        ep_advs = advs_by_ep.get(ep, ())
        for did, cur_key in eligible_deps_by_ep.get(ep, ()):
            pair = (did, ep)
            if pair in used_pairs or cur_key >= t_key:
                continue
            open_items = exp_by_pair.get(pair)
            if open_items:
                if t_mask == 0:
                    used_pairs.add(pair)
                    selected.append((did, eco, pkg, t_text))
                else:
                    cur_mask = 0
                    for aid, _ in open_items:
                        cur_mask |= aid_to_bit[aid]
                    if cur_mask & (~t_mask):
                        _, dval, _ = _pair_stats_for_target(
                            day, deployments[did]["criticality"], cur_mask, t_mask,
                            ep_advs, advisories, adv_coeffs, aid_to_bit, open_items
                        )
                        if dval >= 0.0:
                            used_pairs.add(pair)
                            selected.append((did, eco, pkg, t_text))
            elif safe_latest:
                used_pairs.add(pair)
                selected.append((did, eco, pkg, t_text))

    idx_a = 0
    while idx_a < len(actions) and used_slots < slots:
        sc, kind, _, payload = actions[idx_a]
        idx_a += 1
        if kind == 1:
            did, ep, t_idx = payload
            pair = (did, ep)
            if pair in used_pairs:
                continue
            used_pairs.add(pair)
            selected.append((did, ep[0], ep[1], texts_by_ep[ep][t_idx]))
            used_slots += 1
        else:
            ep, t_idx, mems = payload
            rem_mems = [m for m in mems if (m[0], ep) not in used_pairs]
            if not rem_mems:
                continue
            if len(rem_mems) < len(mems):
                new_sc = _score_batch_defer(
                    dow,
                    [(w, wm) for _, w, wm, _ in rem_mems],
                    shared_other.get((ep, t_idx), ()),
                    shared_batch_eta[(ep, t_idx)],
                    lam,
                    mu0,
                )
                if idx_a < len(actions) and new_sc < actions[idx_a][0]:
                    entry = (new_sc, 0, ("", ep[0], ep[1], t_idx), (ep, t_idx, rem_mems))
                    pos = idx_a
                    while pos < len(actions) and actions[pos][0] > new_sc:
                        pos += 1
                    actions.insert(pos, entry)
                    continue
            eco, pkg = ep
            t_text = texts_by_ep[ep][t_idx]
            used_slots += 1
            used_shared_slots[ep].append(t_idx)
            for did, _, _, _ in sorted(rem_mems, key=lambda x: x[0]):
                pair = (did, ep)
                if pair not in used_pairs:
                    used_pairs.add(pair)
                    selected.append((did, eco, pkg, t_text))
            _piggyback_shared(ep, t_idx)

    # Rule 4 guarantee: never leave slots unused while any allowed upgrade closes an open exposure
    if used_slots < slots and fallback_closers:
        fallback_closers.sort(key=lambda x: (-x[0], x[1], x[2], x[3]))
        for _, did, ep, t_idx in fallback_closers:
            pair = (did, ep)
            if pair in used_pairs:
                continue
            eco, pkg = ep
            t_text = texts_by_ep[ep][t_idx]
            if eco == "plain":
                if used_slots + 1 > slots:
                    continue
                used_slots += 1
                used_pairs.add(pair)
                selected.append((did, eco, pkg, t_text))
            else:
                if t_idx not in used_shared_slots[ep]:
                    if used_slots + 1 > slots:
                        continue
                    used_slots += 1
                    used_shared_slots[ep].append(t_idx)
                    used_pairs.add(pair)
                    selected.append((did, eco, pkg, t_text))
                    _piggyback_shared(ep, t_idx)
                else:
                    used_pairs.add(pair)
                    selected.append((did, eco, pkg, t_text))

    # Budget-exhausted / uncovered-target amended §14 fallback (continues for free shared reuse at capacity)
    if reference:
        used_shared_keys: dict[tuple[str, str], set] = {
            ep: {keys_by_ep[ep][ti] for ti in tis}
            for ep, tis in used_shared_slots.items()
        }
        for _, did, _, ep, t_key, t_text in sorted(reference):
            pair = (did, ep)
            if pair in used_pairs:
                continue
            eco, pkg = ep
            if eco == "plain":
                if used_slots < slots:
                    used_slots += 1
                    used_pairs.add(pair)
                    selected.append((did, eco, pkg, t_text))
            else:
                skeys = used_shared_keys.setdefault(ep, set())
                if t_key in skeys:
                    used_pairs.add(pair)
                    selected.append((did, eco, pkg, t_text))
                elif used_slots < slots:
                    used_slots += 1
                    skeys.add(t_key)
                    used_pairs.add(pair)
                    selected.append((did, eco, pkg, t_text))

    # Proactive spare-slot hygiene (gated on bounded fixes & newest release completely safe)
    if used_slots < slots and has_bounded_fix:
        pkg_installs: dict[tuple[str, str], int] = defaultdict(int)
        for dep in deployments.values():
            for ep in dep["packages"]:
                pkg_installs[ep] += 1

        shared_proactive: dict[tuple[str, str], list[tuple[int, str]]] = defaultdict(list)
        plain_proactive: list[tuple[int, str, tuple[str, str], str]] = []

        for did in sorted(deployments):
            if not dep_eligible[did]:
                continue
            dep = deployments[did]
            crit = dep["criticality"]
            wm = dep_win_mask[did]
            wait = 7
            for d in range(1, 8):
                if wm & (1 << ((dow + d) % 7)):
                    wait = d
                    break
            for ep, cur_key in dep["packages"].items():
                pair = (did, ep)
                if pair in used_pairs or pair in exp_by_pair:
                    continue
                keys = keys_by_ep.get(ep)
                if not keys:
                    continue
                n = len(keys)
                s_idx = safe_latest_idx.get(ep, -1)
                if s_idx != n - 1:
                    continue
                next_idx = bisect.bisect_right(keys, cur_key)
                if next_idx > s_idx:
                    continue
                score = crit * wait * pkg_installs[ep] * (n - next_idx)
                if ep[0] == "plain":
                    plain_proactive.append((score, did, ep, texts_by_ep[ep][s_idx]))
                else:
                    shared_proactive[ep].append((score, did))

        pro_actions = []
        for sc, did, ep, t_text in plain_proactive:
            pro_actions.append((sc, 1, (did, ep[0], ep[1]), (did, ep, t_text)))
        for ep, items in shared_proactive.items():
            pro_actions.append(
                (sum(sc for sc, _ in items), 0, ("", ep[0], ep[1]), (ep, texts_by_ep[ep][-1], [d for _, d in items]))
            )
        pro_actions.sort(key=lambda x: (-x[0], x[1], x[2]))
        for _, kind, _, payload in pro_actions:
            if used_slots >= slots:
                break
            if kind == 1:
                did, ep, t_text = payload
                pair = (did, ep)
                if pair not in used_pairs:
                    used_pairs.add(pair)
                    selected.append((did, ep[0], ep[1], t_text))
                    used_slots += 1
            else:
                ep, t_text, dids = payload
                added = False
                for did in dids:
                    pair = (did, ep)
                    if pair not in used_pairs:
                        used_pairs.add(pair)
                        selected.append((did, ep[0], ep[1], t_text))
                        added = True
                if added:
                    used_slots += 1

    return selected
