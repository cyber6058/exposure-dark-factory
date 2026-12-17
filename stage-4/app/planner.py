"""Optimized Stage 4 dependency-aware, outcomes-aware, slot-sharing bundle patch planner.

Principles:
1. Dependency-aware simultaneous bundle resolution with boundary deduplication:
   Models exact Rule 3 requirements (including requirements of currently running
   yanked releases via `rules.requirements`). Uses an incremental reverse-edge
   checker (`_first_broken_fast`), static connected-component bundle caching,
   and exact incoming-boundary representative roots.
2. Accepted-risk & revision awareness:
   Excludes exposures accepted on the plan day (`accepted_until is not None`)
   which carry weight 0 and are ignored by Rule 4; reads current amended
   severities/ranges and incorporates exact Bayesian late-exploit hazard.
3. Outcomes-driven Bayesian inference (`outcomes` from the last 14 days):
   - Zero-leak duration-aware Bayesian HMM per team (`UP`, `D1..D5`) with
     simultaneous-outage wave detection and probe utilization to deprioritize
     temporarily unavailable teams while preserving 0-slot shared piggybacks
     as free recovery probes.
   - Exact per-deployment pending-late-scan posterior (`H_0` vs `H_pend(t_p)`)
     preventing repeated slot waste on already-upgraded packages awaiting
     delayed scans (`1..14` days) while respecting coverage changes.
4. Unified multi-slot & shared-slot fleet consolidation, exact small-budget tail
   knapsack, strict Rule 3 / Rule 4 compliance, and bounded 2-core latency.

Stateless, deterministic, order-invariant, read-only on inputs, stdlib only.
"""
from __future__ import annotations

import bisect
import heapq
import math
from collections import defaultdict
from itertools import accumulate
from operator import xor

from .baseline_planner import first_fix, last_fix
from .rules import broken, closing_set, holds, requirements

_HORIZON = 21
_DISCOUNT = 0.96
_TAU = 10.0
_INV_TAU = -1.0 / _TAU
_MAX_AGE_EXP = 7000
_PENDING_MAX_AGE = 5
_CAP_SLOTS_MULT = 6.0
_CANDIDATES = 4
_BUNDLE_NODES_PER_PAIR = 180
_BUNDLE_TOTAL_NODES = 30_000
_MAX_BUNDLE_DEPTH = 8

# Stage 4 Bayesian outcomes & late-exploit parameters
_LATE_SHARE = 0.08
_FAIL_SHARE = 0.10
_SECRET_EXPLOIT_SHARE = 0.20
_P_NEED_EXP = 2.5
_P_ENTER_QUIET = 0.003
_P_ENTER_BASE = 0.006
_P_ENTER_WAVE = 0.35
_P_TEAM_FLOOR = 0.001
_D_STAY = (0.985, 0.985, 0.95, 0.08, 0.50)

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
    advs_by_ep: dict[tuple[str, str], list[str]] = defaultdict(list)
    for aid in sorted(advisories):
        adv = advisories[aid]
        advs_by_ep[(adv["ecosystem"], adv["package"])].append(aid)

    keys_by_ep: dict[tuple[str, str], list] = {}
    texts_by_ep: dict[tuple[str, str], list[str]] = {}
    reqs_by_ep: dict[tuple[str, str], list] = {}
    key_to_idx: dict[tuple[str, str], dict] = {}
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
            reqs_by_ep[ep] = []
            key_to_idx[ep] = {}
            cover_masks[ep] = []
            safe_latest_idx[ep] = -1
            newest_dom_from[ep] = 0
            continue
        keys = [r[0] for r in rels]
        texts = [r[1] for r in rels]
        reqs = [r[2] for r in rels]
        keys_by_ep[ep] = keys
        texts_by_ep[ep] = texts
        reqs_by_ep[ep] = reqs
        key_to_idx[ep] = {k: i for i, k in enumerate(keys)}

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
        reqs_by_ep,
        key_to_idx,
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
        p_rem = p * exp_fn(age * _INV_TAU)
        p_not = (1.0 - p) + p_rem
        if _SECRET_EXPLOIT_SHARE > 0.0 and age >= 1:
            max_k = 6 if age > 6 else age - 1
            p_hid = 0.0
            for k in range(max_k + 1):
                a_k = age - k
                p_e = p * (exp_fn((a_k - 1) * _INV_TAU) - exp_fn(a_k * _INV_TAU))
                p_hid += p_e * _SECRET_EXPLOIT_SHARE * (7 - k) / 7.0
            denom = p_not + p_hid
            p_already = p_hid / denom
            p_future = p_rem / denom
            coeffs[aid] = (sev * (1.0 + 9.0 * p_already), 9.0 * sev * p_future)
        else:
            p_post = p_rem / p_not
            coeffs[aid] = (float(sev), 9.0 * sev * p_post)
    return coeffs


def _infer_outcomes(
    day: int,
    deployments: dict,
    outcomes: list[dict],
    texts_by_ep: dict,
    cover_masks: dict,
) -> tuple[dict[str, float], dict[tuple[str, tuple[str, str]], tuple[float, int]]]:
    """Infer team availability (Bayesian HMM) and pending late-scan probabilities (H0/Hpend)."""
    if not outcomes:
        return {}, {}

    p_succ_up = 1.0 - _FAIL_SHARE
    last_conf_day: dict[str, int] = {}
    by_dep_ep_days: dict[tuple[str, tuple[str, str]], list[tuple[int, bool]]] = defaultdict(list)
    by_dep_day_map: dict[tuple[str, int], dict[tuple[str, str], tuple[str, bool]]] = defaultdict(dict)
    by_team_day_deps: dict[tuple[str, int], set[str]] = defaultdict(set)
    teams_seen: set[str] = set()
    min_day = day

    for o in outcomes:
        pday = o["day"]
        if pday >= day or pday < day - 14:
            continue
        if pday < min_day:
            min_day = pday
        did = o["deployment_id"]
        tid = o["team_id"]
        ep = (o["ecosystem"], o["package"])
        vtext = o["version"]
        conf = bool(o["confirmed"])
        teams_seen.add(tid)
        if conf:
            prev = last_conf_day.get(did, -1)
            if pday > prev:
                last_conf_day[did] = pday
        by_dep_ep_days[(did, ep)].append((pday, conf))
        # Deduplicate deterministically if identical (did, pday, ep) appears
        prev_rec = by_dep_day_map[(did, pday)].get(ep)
        if prev_rec is None or (conf and not prev_rec[1]) or (conf == prev_rec[1] and vtext > prev_rec[0]):
            by_dep_day_map[(did, pday)][ep] = (vtext, conf)
        by_team_day_deps[(tid, pday)].add(did)

    if not teams_seen:
        return {}, {}

    by_dep_day: dict[tuple[str, int], list[tuple[tuple[str, str], str, bool]]] = {
        k: [(ep, vt, cf) for ep, (vt, cf) in sorted(v.items())]
        for k, v in by_dep_day_map.items()
    }

    max_conf_dep_ep: dict[tuple[str, tuple[str, str]], int] = {}
    for key_de, recs in by_dep_ep_days.items():
        mc = -1
        for pday, conf in recs:
            if conf and pday > mc:
                mc = pday
        if mc >= 0:
            max_conf_dep_ep[key_de] = mc

    first_unconf_after_conf_dep: dict[str, int] = {}
    for (did, pday), items in by_dep_day.items():
        if pday <= last_conf_day.get(did, -1):
            continue
        if all(not conf for _, _, conf in items):
            prev = first_unconf_after_conf_dep.get(did)
            if prev is None or pday < prev:
                first_unconf_after_conf_dep[did] = pday

    # Part A: Zero-leak duration-aware Bayesian HMM per team
    team_day_ev: dict[tuple[str, int], tuple[bool, list[int], list[int]]] = {}
    day_multi_fail_teams: dict[int, int] = defaultdict(int)
    total_multi_fail_events = 0

    for (tid, pday), dids in sorted(by_team_day_deps.items()):
        has_unambig = False
        fresh_fail_ks: list[int] = []
        all_fail_ks: list[int] = []
        for did in sorted(dids):
            items = by_dep_day[(did, pday)]
            dep_any_conf = False
            for ep, _vt, conf in items:
                if conf:
                    dep_any_conf = True
                    if max_conf_dep_ep.get((did, ep), -1) == pday:
                        has_unambig = True
            if not dep_any_conf:
                k_i = len(items)
                all_fail_ks.append(k_i)
                first_u = first_unconf_after_conf_dep.get(did)
                if first_u is None or first_u == pday:
                    fresh_fail_ks.append(k_i)
        team_day_ev[(tid, pday)] = (has_unambig, fresh_fail_ks, all_fail_ks)
        if not has_unambig and len(fresh_fail_ks) >= 2:
            day_multi_fail_teams[pday] += 1
            total_multi_fail_events += 1

    team_up_today: dict[str, float] = {}
    team_up_hist: dict[tuple[str, int], float] = {}
    s1, s2, s3, s4, s5 = _D_STAY

    for tid in sorted(teams_seen):
        st = [0.999, 0.0002, 0.0002, 0.0002, 0.0002, 0.0002]
        prev_p_up = 0.999
        for t in range(min_day, day):
            if t > min_day:
                pe = (
                    _P_ENTER_WAVE
                    if day_multi_fail_teams.get(t, 0) >= 2
                    else (_P_ENTER_BASE if total_multi_fail_events >= 2 else _P_ENTER_QUIET)
                )
                u, d1, d2, d3, d4, d5 = st
                st = [
                    u * (1.0 - pe)
                    + d1 * (1.0 - s1)
                    + d2 * (1.0 - s2)
                    + d3 * (1.0 - s3)
                    + d4 * (1.0 - s4)
                    + d5 * (1.0 - s5),
                    u * pe,
                    d1 * s1,
                    d2 * s2,
                    d3 * s3,
                    d4 * s4 + d5 * s5,
                ]

            ev = team_day_ev.get((tid, t))
            if ev is not None:
                has_unambig, fresh_fail_ks, all_fail_ks = ev
                if has_unambig:
                    for i in range(1, 6):
                        st[i] *= 1e-6
                else:
                    fail_ks = all_fail_ks if prev_p_up < 0.5 else fresh_fail_ks
                    if fail_ks:
                        age = day - t
                        rem_frac = (15.0 - age) / 14.0 if age <= 14 else 0.0
                        if rem_frac < 0.0:
                            rem_frac = 0.0
                        lik_up = 1.0
                        for k_d in fail_ks:
                            fk = _FAIL_SHARE ** k_d
                            lik_up *= fk + (1.0 - fk) * _LATE_SHARE * rem_frac
                        st[0] *= lik_up
            tot = sum(st)
            if tot > 0.0:
                inv = 1.0 / tot
                st = [x * inv for x in st]
            prev_p_up = st[0]
            team_up_hist[(tid, t)] = prev_p_up

        u, d1, d2, d3, d4, d5 = st
        p_up_now = (
            u
            + d1 * (1.0 - s1)
            + d2 * (1.0 - s2)
            + d3 * (1.0 - s3)
            + d4 * (1.0 - s4)
            + d5 * (1.0 - s5)
        )
        team_up_today[tid] = max(_P_TEAM_FLOOR, min(1.0, p_up_now))

    # Part B: Exact Deployment Pending-Scan Posterior H_0 vs H_pend(t_p)
    dep_ep_pending: dict[tuple[str, tuple[str, str]], tuple[float, int]] = {}
    text_to_idx_cache: dict[tuple[str, str], dict[str, int]] = {}
    unconf_days_by_dep: dict[str, list[tuple[int, list[tuple[tuple[str, str], str]]]]] = defaultdict(list)

    for (did, pday), items in by_dep_day.items():
        if pday <= last_conf_day.get(did, -1):
            continue
        unconf_items = [(ep, vt) for ep, vt, conf in items if not conf]
        if unconf_items:
            unconf_days_by_dep[did].append((pday, unconf_items))

    for did in sorted(unconf_days_by_dep):
        dep = deployments.get(did)
        if dep is None:
            continue
        tid = dep.get("team_id")
        day_list = unconf_days_by_dep[did]
        day_list.sort(key=lambda x: x[0])
        r = len(day_list)
        q_day = []
        k_day = []
        for pday, items in day_list:
            p_up = team_up_hist.get((tid, pday), 0.999)
            q_day.append(1.0 - p_succ_up * p_up)
            k_day.append(len(items))

        prefix_fail = [1.0] * (r + 1)
        for i in range(r):
            prefix_fail[i + 1] = prefix_fail[i] * (q_day[i] ** k_day[i])
        w_0 = prefix_fail[r]

        w_p = [0.0] * r
        for i in range(r):
            age = day - day_list[i][0]
            rem_frac = (15.0 - age) / 14.0 if age <= 14 else 0.0
            if rem_frac <= 0.0:
                continue
            w_p[i] = prefix_fail[i] * (1.0 - (q_day[i] ** k_day[i])) * _LATE_SHARE * rem_frac

        denom = w_0 + sum(w_p)
        if denom <= 0.0:
            continue

        ep_attempts: dict[tuple[str, str], list[tuple[int, int]]] = defaultdict(list)
        for i, (_pday, items) in enumerate(day_list):
            for ep, vtext in items:
                tmap = text_to_idx_cache.get(ep)
                if tmap is None:
                    tlist = texts_by_ep.get(ep, ())
                    tmap = {t: idx for idx, t in enumerate(tlist)}
                    text_to_idx_cache[ep] = tmap
                tidx = tmap.get(vtext)
                if tidx is None:
                    continue
                ep_attempts[ep].append((i, cover_masks[ep][tidx]))

        for ep, att in sorted(ep_attempts.items()):
            union_mask = 0
            att_indices = []
            for idx_i, tmask in att:
                union_mask |= tmask
                att_indices.append(idx_i)
            att_set = set(att_indices)
            num = w_0
            for i in range(r):
                wi = w_p[i]
                if wi <= 0.0:
                    continue
                prob_ep_fail = 1.0
                if i in att_set:
                    ki = k_day[i]
                    if ki <= 1:
                        prob_ep_fail = 0.0
                    else:
                        qi = q_day[i]
                        prob_ep_fail *= qi * (1.0 - (qi ** (ki - 1))) / (1.0 - (qi ** ki))
                if prob_ep_fail > 0.0:
                    for j in att_indices:
                        if j > i:
                            prob_ep_fail *= q_day[j]
                num += wi * prob_ep_fail
            p_need = num / denom
            if p_need < 0.999:
                if _P_NEED_EXP != 1.0:
                    p_need = p_need ** _P_NEED_EXP
                dep_ep_pending[(did, ep)] = (max(0.005, p_need), union_mask)

    return team_up_today, dep_ep_pending


def _build_w_vec_and_stats(
    crit: int,
    sum_a: float,
    sum_b: float,
    cliff_a: dict[int, float] | None,
    cliff_b: dict[int, float] | None,
) -> tuple[list[float], float, float]:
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
    pending_info: tuple[float, int] | None = None,
) -> tuple[float, float, dict[int, float] | None, dict[int, float] | None]:
    sum_a = 0.0
    sum_b = 0.0
    cliff_a: dict[int, float] | None = None
    cliff_b: dict[int, float] | None = None
    if closed_mask is None and pending_info is None:
        for aid, fix_by_day in items:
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

    p_need_val = pending_info[0] if pending_info is not None else 1.0
    p_res_mask = pending_info[1] if pending_info is not None else -1
    for aid, fix_by_day in items:
        bit = aid_to_bit[aid]
        if closed_mask is not None and not (closed_mask & bit):
            continue
        a, b = adv_coeffs[aid]
        if a == 0.0 and b == 0.0:
            continue
        if pending_info is not None and not (p_res_mask & bit):
            a *= p_need_val
            b *= p_need_val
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
    pending_info: tuple[float, int] | None = None,
) -> tuple[list[float], float, float]:
    closed_mask = cur_mask & (~t_mask)
    sum_a, sum_b, cliff_a, cliff_b = _aggregate_exposures(
        day, open_items, adv_coeffs, closed_mask, aid_to_bit, pending_info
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


def _elig_horizon_bits(day: int, dow: int, win_mask: int, freezes: list) -> int:
    bits = 0
    if not freezes:
        for dt in range(_HORIZON):
            if win_mask & (1 << ((dow + dt) % 7)):
                bits |= 1 << dt
        return bits
    for dt in range(_HORIZON):
        if win_mask & (1 << ((dow + dt) % 7)):
            d = day + dt
            if not any(lo <= d <= hi for lo, hi in freezes):
                bits |= 1 << dt
    return bits


def _score_single_defer_bits(
    elig_bits: int,
    w_vec: list[float],
    pend_eta: int | None,
    slot_lam: float,
) -> float:
    gammas = _GAMMAS
    if pend_eta is not None:
        t_merge = _HORIZON
        for t in range(pend_eta, _HORIZON + 1):
            if t == _HORIZON or (elig_bits & (1 << t)):
                t_merge = t
                break
        best_defer = 1e30
        cum = 0.0
        for t in range(1, _HORIZON + 1):
            w_s = w_vec[t - 1] if (t - 1) < t_merge else 0.0
            cum += (w_s - slot_lam) * gammas[t - 1]
            if t == _HORIZON or (elig_bits & (1 << t)):
                if cum < best_defer:
                    best_defer = cum
        return best_defer
    best_defer = 1e30
    cum = 0.0
    for t in range(1, _HORIZON + 1):
        cum += (w_vec[t - 1] - slot_lam) * gammas[t - 1]
        if t == _HORIZON or (elig_bits & (1 << t)):
            if cum < best_defer:
                best_defer = cum
    return best_defer


def _min_future_cost_bits(
    members: list[tuple[list[float], int]],
    pend_eta: int | None,
    open_mu0: float,
) -> float:
    if not members:
        return 0.0
    by_eb: dict[int, list[float]] = {}
    for w_vec, eb in members:
        feb = eb & ~1
        acc = by_eb.get(feb)
        if acc is None:
            by_eb[feb] = list(w_vec)
        else:
            for dt in range(_HORIZON):
                acc[dt] += w_vec[dt]

    gammas = _GAMMAS
    groups: list[tuple[int, list[float]]] = []
    for feb in sorted(by_eb):
        w_sum = by_eb[feb]
        if pend_eta is not None:
            t_merge = _HORIZON
            for t in range(pend_eta, _HORIZON + 1):
                if t == _HORIZON or (feb & (1 << t)):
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
        groups.append((feb, pref))

    if open_mu0 <= 0.0:
        early = 0.0
        for feb, pref in groups:
            tf = _HORIZON
            for t in range(1, _HORIZON):
                if feb & (1 << t):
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
            savings = 0.0
            for gi, (feb, pref) in enumerate(groups):
                if feb & bit_t:
                    diff = cur_loss[gi] - pref[t]
                    if diff > 0.0:
                        savings += diff
            net = savings - open_mu0 * gammas[t]
            if net > best_net:
                best_net = net
                best_t = t
        if best_t < 0:
            break
        bit_t = 1 << best_t
        used_days |= bit_t
        chosen_slot_cost += open_mu0 * gammas[best_t]
        for gi, (feb, pref) in enumerate(groups):
            if (feb & bit_t) and pref[best_t] < cur_loss[gi]:
                total_loss -= cur_loss[gi] - pref[best_t]
                cur_loss[gi] = pref[best_t]
        cand = total_loss + chosen_slot_cost
        if cand < best_cost:
            best_cost = cand
    return best_cost


def _score_batch_defer_bits(
    today_mems: list[tuple[list[float], int]],
    other_mems: list[tuple[list[float], int]],
    pend_eta: int | None,
    lam: float,
    mu0: float,
    slot_cnt: int,
) -> float:
    open_mu0 = slot_cnt * mu0
    if not other_mems:
        if len(today_mems) == 1:
            return _score_single_defer_bits(today_mems[0][1], today_mems[0][0], pend_eta, slot_cnt * lam)
        return _min_future_cost_bits(today_mems, pend_eta, open_mu0) - open_mu0
    c_both = _min_future_cost_bits(today_mems + other_mems, pend_eta, open_mu0)
    c_other = _min_future_cost_bits(other_mems, pend_eta, open_mu0)
    return (c_both - c_other) - open_mu0


def _first_broken_fast(
    running: dict,
    moves: dict,
    needs: dict,
    rev_deps: dict,
):
    for p, pv in moves.items():
        edges = needs.get((p, pv))
        if edges:
            for dep_ep, rng in edges:
                dv = moves.get(dep_ep, running.get(dep_ep))
                if dv is None or not holds(dv, rng):
                    return p, pv, dep_ep, rng, dv
        holders = rev_deps.get(p)
        if holders:
            for h in holders:
                if h in moves:
                    continue
                hv = running[h]
                h_edges = needs.get((h, hv))
                if h_edges:
                    for dep_ep, rng in h_edges:
                        if dep_ep == p and not holds(pv, rng):
                            return h, hv, p, rng, pv
    return None


def _build_rev_deps(pkgs: dict, needs: dict) -> dict[tuple[str, str], list[tuple[str, str]]]:
    rev: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    for ep, vk in pkgs.items():
        edges = needs.get((ep, vk))
        if edges:
            for dep_ep, _ in edges:
                if dep_ep in pkgs:
                    rev[dep_ep].append(ep)
    return rev


def _build_static_components(needs: dict) -> dict[tuple[str, str], tuple[tuple[str, str], ...]]:
    """Build static undirected connected components of packages appearing in `needs`."""
    adj: dict[tuple[str, str], set[tuple[str, str]]] = defaultdict(set)
    for (p, _), edges in needs.items():
        for dep_ep, _ in edges:
            adj[p].add(dep_ep)
            adj[dep_ep].add(p)
    comp_of: dict[tuple[str, str], tuple[tuple[str, str], ...]] = {}
    for start in sorted(adj):
        if start in comp_of:
            continue
        stack = [start]
        comp = {start}
        while stack:
            u = stack.pop()
            for v in adj[u]:
                if v not in comp:
                    comp.add(v)
                    stack.append(v)
        ctup = tuple(sorted(comp))
        for node in ctup:
            comp_of[node] = ctup
    return comp_of


def _apply_moves_to_dep(
    did: str,
    moves: dict,
    dep_running: dict,
    dep_moved: dict,
    dep_rev: dict,
    needs: dict,
    has_needs: bool,
):
    run = dep_running[did]
    mov = dep_moved[did]
    if has_needs:
        rev = dep_rev[did]
        for p, new_v in moves.items():
            old_v = run[p]
            old_edges = needs.get((p, old_v))
            if old_edges:
                for dep_ep, _ in old_edges:
                    lst = rev.get(dep_ep)
                    if lst and p in lst:
                        lst.remove(p)
            run[p] = new_v
            mov.add(p)
            new_edges = needs.get((p, new_v))
            if new_edges:
                for dep_ep, _ in new_edges:
                    if dep_ep in run:
                        lst = rev.setdefault(dep_ep, [])
                        if p not in lst:
                            lst.append(p)
    else:
        for p, new_v in moves.items():
            run[p] = new_v
            mov.add(p)


def plan(
    day: int,
    slots: int,
    deployments: dict,
    releases: dict,
    advisories: dict,
    exposures: list,
    outcomes: list = (),
) -> list[tuple[str, str, str, str]]:
    """Compute allowed Stage 4 upgrades taking <= slots slots, obeying rules 3 and 4."""
    if slots <= 0 or not deployments:
        return []

    dow = day % 7
    needs = requirements(deployments, releases)
    has_needs = bool(needs)
    comp_of = _build_static_components(needs) if has_needs else {}
    ep_cut_points: dict[tuple[str, str], list] = {}
    if has_needs:
        cuts_tmp: dict[tuple[str, str], set] = defaultdict(set)
        for edges in needs.values():
            for dep_ep, (lo, hi) in edges:
                if lo is not None:
                    cuts_tmp[dep_ep].add(lo)
                if hi is not None:
                    cuts_tmp[dep_ep].add(hi)
        for dep_ep, cset in cuts_tmp.items():
            ep_cut_points[dep_ep] = sorted(cset)

    (
        advs_by_ep,
        keys_by_ep,
        texts_by_ep,
        reqs_by_ep,
        key_to_idx,
        cover_masks,
        safe_latest_idx,
        newest_dom_from,
        aid_to_bit,
        pending_pub_day,
    ) = _index_packages(day, releases, advisories)
    adv_coeffs = _precompute_advisory_coeffs(day, advisories)
    adv_ep = {aid: (adv["ecosystem"], adv["package"]) for aid, adv in advisories.items()}
    team_up_today, dep_ep_pending = _infer_outcomes(day, deployments, outcomes, texts_by_ep, cover_masks)

    dep_win_mask: dict[str, int] = {}
    dep_elig_bits: dict[str, int] = {}
    dep_eligible: dict[str, bool] = {}
    dep_running: dict[str, dict] = {}
    dep_moved: dict[str, set] = {}
    dep_rev: dict[str, dict] = {}

    for did, dep in deployments.items():
        wm = 0
        for w in dep["windows"]:
            wm |= 1 << w
        dep_win_mask[did] = wm
        eb = _elig_horizon_bits(day, dow, wm, dep.get("freezes", ()))
        dep_elig_bits[did] = eb
        is_elig = (not dep["frozen"]) and bool(wm & (1 << dow))
        dep_eligible[did] = is_elig
        if is_elig:
            pkgs = dict(dep["packages"])
            dep_running[did] = pkgs
            dep_moved[did] = set()
            if has_needs:
                dep_rev[did] = _build_rev_deps(pkgs, needs)

    exp_by_pair: dict[tuple[str, tuple[str, str]], list[tuple[str, int]]] = defaultdict(list)
    for e in exposures:
        if e.get("accepted_until") is not None:
            continue
        aid = e["advisory_id"]
        ep_a = adv_ep.get(aid)
        if ep_a is not None:
            exp_by_pair[(e["deployment_id"], ep_a)].append((aid, e["fix_by"]))
    for items in exp_by_pair.values():
        if len(items) > 1:
            items.sort()

    pkg_has_any_reqs: dict[tuple[str, str], bool] = {}
    if has_needs:
        for ep, rlist in reqs_by_ep.items():
            pkg_has_any_reqs[ep] = any(bool(r) for r in rlist)

    ranked_masks_cache: dict[tuple[str, str], tuple] = {}
    suffixes_cache: dict[tuple[str, str], list[int]] = {}
    bundle_budget = [_BUNDLE_TOTAL_NODES]
    # Phase-2 connected-component cache: (ep, cur_mask_sig, comp_state) -> moves dict or None
    phase2_bundle_cache: dict[tuple, dict | None] = {}
    # Memoized safe-target stats for (did, ep) when t_mask == 0
    pair_safe_stats: dict[tuple[str, tuple[str, str]], tuple[list[float], float, float]] = {}

    def _get_ranked(ep: tuple[str, str]):
        res = ranked_masks_cache.get(ep)
        if res is None:
            res = _rank_masks(cover_masks[ep], advs_by_ep.get(ep, ()), adv_coeffs)
            ranked_masks_cache[ep] = res
        return res

    def _get_suffix(ep: tuple[str, str]) -> list[int]:
        suf = suffixes_cache.get(ep)
        if suf is None:
            ms = cover_masks[ep]
            suf = ms.copy()
            for j in range(len(suf) - 2, -1, -1):
                suf[j] &= suf[j + 1]
            suffixes_cache[ep] = suf
        return suf

    def _eval_bundle_stats(
        did: str,
        moves: dict[tuple[str, str], tuple],
    ) -> tuple[list[float], float, float, int | None]:
        crit = deployments[did]["criticality"]
        w_tot: list[float] | None = None
        disc_tot = 0.0
        r7_tot = 0.0
        min_eta: int | None = None

        for ep, vkey in moves.items():
            t_idx = key_to_idx[ep][vkey]
            t_mask = cover_masks[ep][t_idx]
            open_items = exp_by_pair.get((did, ep))
            if open_items:
                if t_mask == 0:
                    cached = pair_safe_stats.get((did, ep))
                    if cached is not None:
                        wv, dv, r7 = cached
                    else:
                        pinfo = dep_ep_pending.get((did, ep))
                        sa, sb, ca, cb = _aggregate_exposures(
                            day, open_items, adv_coeffs, None, aid_to_bit, pinfo
                        )
                        wv, dv, r7 = _build_w_vec_and_stats(crit, sa, sb, ca, cb)
                        pair_safe_stats[(did, ep)] = (wv, dv, r7)
                else:
                    cm = 0
                    for aid, _ in open_items:
                        cm |= aid_to_bit[aid]
                    ep_advs = advs_by_ep.get(ep, ())
                    pinfo = dep_ep_pending.get((did, ep))
                    wv, dv, r7 = _pair_stats_for_target(
                        day, crit, cm, t_mask, ep_advs, advisories, adv_coeffs, aid_to_bit, open_items, pinfo
                    )
                    eta = _earliest_pending_eta(day, t_mask, ep_advs, pending_pub_day) if pending_pub_day else None
                    if eta is not None and (min_eta is None or eta < min_eta):
                        min_eta = eta
            elif t_mask:
                ep_advs = advs_by_ep.get(ep, ())
                wv, dv, r7 = _pair_stats_for_target(
                    day, crit, 0, t_mask, ep_advs, advisories, adv_coeffs, aid_to_bit, ()
                )
            else:
                continue
            if w_tot is None:
                w_tot = list(wv)
            else:
                for i in range(_HORIZON):
                    w_tot[i] += wv[i]
            disc_tot += dv
            r7_tot += r7

        if w_tot is None:
            w_tot = [0.0] * _HORIZON
        elif team_up_today:
            p_team = team_up_today.get(deployments[did].get("team_id"), 1.0)
            if p_team < 1.0:
                w_tot = [w * p_team for w in w_tot]
                disc_tot *= p_team
                r7_tot *= p_team
        return w_tot, disc_tot, r7_tot, min_eta

    def _ordered_repair_versions(
        ep: tuple[str, str],
        running: dict,
        fixed_vals: dict,
        is_dep: bool,
        bounds,
        paid_shared: set,
    ) -> list[tuple]:
        cur = running[ep]
        keys = keys_by_ep.get(ep)
        if not keys:
            return []
        next_idx = bisect.bisect_right(keys, cur)
        n = len(keys)
        if next_idx >= n:
            return []
        masks = cover_masks[ep]
        rlist = reqs_by_ep[ep]
        is_shared = ep[0] != "plain"

        paid_safe = []
        safe_vers = []
        unsafe_vers = []
        # Deduplicate repair candidates to keep branching tiny (O(1) per repair package)
        best_safe_unbounded = None
        min_bounded = 1 << 30
        best_safe_newest = None

        for idx in range(n - 1, next_idx - 1, -1):
            vk = keys[idx]
            if is_dep and not holds(vk, bounds):
                continue
            edges = rlist[idx]
            bounded_cnt = 0
            if edges:
                ok = True
                for dep_ep, rng in edges:
                    if dep_ep not in running:
                        ok = False
                        break
                    if dep_ep in fixed_vals and not holds(fixed_vals[dep_ep], rng):
                        ok = False
                        break
                    if rng[1] is not None:
                        bounded_cnt += 1
                if not ok:
                    continue
            if masks[idx] == 0:
                if is_shared and (ep, vk) in paid_shared:
                    if len(paid_safe) < 2:
                        paid_safe.append(vk)
                if best_safe_newest is None:
                    best_safe_newest = vk
                if bounded_cnt < min_bounded:
                    min_bounded = bounded_cnt
                    best_safe_unbounded = vk
                # If we already have an unbounded newest safe (and no paid_shared), no older safe can beat it
                if best_safe_newest is not None and min_bounded == 0 and (not is_shared or not paid_shared):
                    break
            else:
                if best_safe_newest is None and len(unsafe_vers) < 3:
                    unsafe_vers.append((masks[idx].bit_count(), -idx, vk))

        if best_safe_unbounded is not None:
            safe_vers.append(best_safe_unbounded)
        if best_safe_newest is not None and best_safe_newest != best_safe_unbounded:
            safe_vers.append(best_safe_newest)

        if paid_safe:
            seen_ps = set(paid_safe)
            safe_vers = [v for v in safe_vers if v not in seen_ps]
        if safe_vers or paid_safe:
            return paid_safe + safe_vers
        if unsafe_vers:
            unsafe_vers.sort()
        return [vk for _, _, vk in unsafe_vers]

    def _boundary_safe_roots(
        ep: tuple[str, str],
        next_idx: int,
        s_idx: int,
        running: dict,
        rev: dict,
    ) -> list[int]:
        """Exact equivalence-class representative safe target indices for `ep`.

        Takes the newest safe version in every interval induced by all requirement
        bounds (from both running and newer releases) targeting `ep`, plus the
        newest safe version overall. 100% complete for compatibility while bounded
        by the number of distinct requirement bounds on `ep`.
        """
        keys = keys_by_ep[ep]
        masks = cover_masks[ep]
        rep_set: set[int] = {s_idx}
        cuts = ep_cut_points.get(ep)
        if cuts:
            for c_key in cuts:
                idx = bisect.bisect_left(keys, c_key) - 1
                while idx >= next_idx and masks[idx] != 0:
                    idx -= 1
                if idx >= next_idx:
                    rep_set.add(idx)
        # Also include oldest safe if ep itself has outgoing requirements (different releases of ep may have different reqs)
        if pkg_has_any_reqs.get(ep, False):
            # Include up to 3 distinct outgoing-req signatures among safe versions, newest first
            seen_reqs = {tuple(reqs_by_ep[ep][i]) for i in rep_set}
            for idx in range(s_idx - 1, next_idx - 1, -1):
                if masks[idx] == 0:
                    rsig = tuple(reqs_by_ep[ep][idx])
                    if rsig not in seen_reqs:
                        seen_reqs.add(rsig)
                        rep_set.add(idx)
                        if len(seen_reqs) >= 6:
                            break
        return sorted(rep_set, reverse=True)

    def _find_best_bundle(
        did: str,
        ep: tuple[str, str],
        open_items: list[tuple[str, int]],
        max_slots_avail: int,
        paid_shared: set,
        *,
        use_phase2_cache: bool = False,
    ) -> dict[tuple[str, str], tuple] | None:
        running = dep_running[did]
        moved = dep_moved[did]
        if ep in moved or ep not in running:
            return None
        cur_key = running[ep]
        keys = keys_by_ep.get(ep)
        if not keys:
            return None
        n = len(keys)
        next_idx = bisect.bisect_right(keys, cur_key)
        if next_idx >= n:
            return None

        masks = cover_masks[ep]
        s_idx = safe_latest_idx[ep]
        rev = dep_rev.get(did) if has_needs else None
        ep_has_deps = has_needs and (
            bool(rev and rev.get(ep)) or pkg_has_any_reqs.get(ep, False)
        )

        if not ep_has_deps:
            if s_idx >= next_idx:
                t_idx = s_idx
            elif next_idx >= newest_dom_from[ep]:
                cur_mask = 0
                for aid, _ in open_items:
                    cur_mask |= aid_to_bit[aid]
                if (cur_mask & (~masks[n - 1])) == 0:
                    return None
                t_idx = n - 1
            else:
                cur_mask = 0
                for aid, _ in open_items:
                    cur_mask |= aid_to_bit[aid]
                order, latest = _get_ranked(ep)
                t_idx = -1
                best_val = -1e30
                crit = deployments[did]["criticality"]
                ep_advs = advs_by_ep.get(ep, ())
                checked = 0
                for m in order:
                    idx = -latest[m][1]
                    if idx >= next_idx and (cur_mask & (~m)):
                        _, val, _ = _pair_stats_for_target(
                            day, crit, cur_mask, m, ep_advs, advisories, adv_coeffs, aid_to_bit, open_items
                        )
                        if val > best_val or (val == best_val and idx > t_idx):
                            best_val = val
                            t_idx = idx
                        checked += 1
                        if checked >= _CANDIDATES:
                            break
                if t_idx < 0:
                    return None
            vk = keys[t_idx]
            cost = 0 if (ep[0] != "plain" and (ep, vk) in paid_shared) else 1
            if cost > max_slots_avail:
                return None
            return {ep: vk}

        cur_mask = 0
        if s_idx < next_idx:
            for aid, _ in open_items:
                cur_mask |= aid_to_bit[aid]

        # Connected-component memoization in Phase 2 (when moved and paid_shared are empty)
        cache_key = None
        if use_phase2_cache:
            comp = comp_of.get(ep)
            if comp is not None:
                c_state = tuple(running.get(p) for p in comp)
                cache_key = (ep, cur_mask if s_idx < next_idx else -1, c_state)
                if cache_key in phase2_bundle_cache:
                    cached_res = phase2_bundle_cache[cache_key]
                    return dict(cached_res) if cached_res is not None else None

        # Determine boundary-representative safe targets & partial targets
        safe_roots: list[int] = []
        partial_targets: list[int] = []
        if s_idx >= next_idx:
            safe_roots = _boundary_safe_roots(ep, next_idx, s_idx, running, rev)
        else:
            if next_idx >= newest_dom_from[ep]:
                if cur_mask & (~masks[n - 1]):
                    partial_targets.append(n - 1)
            else:
                order, latest = _get_ranked(ep)
                for m in order:
                    idx = -latest[m][1]
                    if idx >= next_idx and (cur_mask & (~m)):
                        partial_targets.append(idx)
                        if len(partial_targets) >= 6:
                            break
            if not partial_targets:
                suf = _get_suffix(ep)
                if (cur_mask & (~suf[next_idx])) == 0:
                    if cache_key is not None:
                        phase2_bundle_cache[cache_key] = None
                    return None
                for idx in range(n - 1, next_idx - 1, -1):
                    if cur_mask & (~masks[idx]):
                        partial_targets.append(idx)
                        if len(partial_targets) >= 6:
                            break

        # Pass 1: Zero-repair (1-package) check using tightest incoming upper bound!
        is_shared = ep[0] != "plain"
        if safe_roots:
            min_hi = None
            holders = rev.get(ep)
            if holders:
                for h in holders:
                    h_edges = needs.get((h, running[h]))
                    if not h_edges:
                        continue
                    for dep_ep, (_, hi) in h_edges:
                        if dep_ep == ep and hi is not None:
                            if min_hi is None or hi < min_hi:
                                min_hi = hi
            if pkg_has_any_reqs.get(ep, False):
                # Prefer newest safe zero-repair version with fewest bounded outgoing reqs
                # so upgrading a client also permanently unblocks its required libraries.
                best_p1 = None
                best_p1_bnd = 1 << 30
                for idx in safe_roots:
                    vk = keys[idx]
                    if min_hi is not None and vk >= min_hi:
                        continue
                    c = 0 if (is_shared and (ep, vk) in paid_shared) else 1
                    if c > max_slots_avail:
                        continue
                    if _first_broken_fast(running, {ep: vk}, needs, rev) is None:
                        bnd = sum(1 for _, (_, hi) in reqs_by_ep[ep][idx] if hi is not None)
                        if bnd < best_p1_bnd:
                            best_p1_bnd = bnd
                            best_p1 = vk
                            if bnd == 0:
                                break
                if best_p1 is not None:
                    res = {ep: best_p1}
                    if cache_key is not None:
                        phase2_bundle_cache[cache_key] = dict(res)
                    return res
            else:
                for idx in safe_roots:
                    vk = keys[idx]
                    if min_hi is not None and vk >= min_hi:
                        continue
                    c = 0 if (is_shared and (ep, vk) in paid_shared) else 1
                    if c > max_slots_avail:
                        continue
                    if _first_broken_fast(running, {ep: vk}, needs, rev) is None:
                        res = {ep: vk}
                        if cache_key is not None:
                            phase2_bundle_cache[cache_key] = dict(res)
                        return res

        # Pass 2: Pruned multi-package repair search
        if bundle_budget[0] <= 0:
            return None

        root_indices: list[int] = []
        ordered_safe = safe_roots
        if pkg_has_any_reqs.get(ep, False) and len(safe_roots) > 1:
            ordered_safe = sorted(
                safe_roots,
                key=lambda i: (sum(1 for _, (_, hi) in reqs_by_ep[ep][i] if hi is not None), -i),
            )
        if is_shared and paid_shared:
            for idx in ordered_safe:
                if (ep, keys[idx]) in paid_shared:
                    root_indices.append(idx)
            for idx in ordered_safe:
                if (ep, keys[idx]) not in paid_shared:
                    root_indices.append(idx)
        else:
            root_indices = list(ordered_safe)
        root_indices.extend(partial_targets)
        if not root_indices:
            if cache_key is not None:
                phase2_bundle_cache[cache_key] = None
            return None

        best_moves: dict | None = None
        best_cost = max_slots_avail + 1
        nodes_left = [min(_BUNDLE_NODES_PER_PAIR, bundle_budget[0])]

        fixed = set(moved)
        fixed_vals = {p: running[p] for p in moved}

        def search(chosen: dict, cur_cost: int, cost_limit: int) -> bool:
            nonlocal best_moves, best_cost
            if nodes_left[0] <= 0:
                return False
            nodes_left[0] -= 1
            bundle_budget[0] -= 1

            prob = _first_broken_fast(running, chosen, needs, rev)
            if prob is None:
                best_moves = dict(chosen)
                best_cost = cur_cost
                return True

            if len(chosen) >= _MAX_BUNDLE_DEPTH:
                return False

            holder, _, dep_ep, rng, _ = prob
            repair = dep_ep if dep_ep not in fixed else holder
            if repair not in running or repair in fixed:
                return False

            cand_vers = _ordered_repair_versions(
                repair, running, fixed_vals, repair == dep_ep, rng, paid_shared
            )
            if not cand_vers:
                return False

            r_shared = repair[0] != "plain"
            fixed.add(repair)
            found_any = False
            for r_vk in cand_vers:
                add_c = 0 if (r_shared and (repair, r_vk) in paid_shared) else 1
                new_cost = cur_cost + add_c
                if new_cost >= cost_limit:
                    continue
                chosen[repair] = r_vk
                fixed_vals[repair] = r_vk
                if search(chosen, new_cost, min(cost_limit, best_cost)):
                    found_any = True
                    if best_cost <= new_cost:
                        del chosen[repair]
                        del fixed_vals[repair]
                        fixed.remove(repair)
                        return True
                del chosen[repair]
                del fixed_vals[repair]
                if nodes_left[0] <= 0:
                    break
            fixed.remove(repair)
            return found_any

        for idx in root_indices:
            if nodes_left[0] <= 0:
                break
            vk = keys[idx]
            c0 = 0 if (is_shared and (ep, vk) in paid_shared) else 1
            if c0 >= best_cost:
                continue
            r_edges = reqs_by_ep[ep][idx]
            if r_edges:
                bad = False
                for dep_ep, rng in r_edges:
                    if dep_ep not in running:
                        bad = True
                        break
                    if dep_ep in moved and not holds(running[dep_ep], rng):
                        bad = True
                        break
                if bad:
                    continue
            fixed.add(ep)
            fixed_vals[ep] = vk
            search({ep: vk}, c0, best_cost)
            fixed.remove(ep)
            del fixed_vals[ep]
            if best_moves is not None:
                is_safe_root = masks[idx] == 0
                if is_safe_root and best_cost <= 2 and (not is_shared or not paid_shared):
                    break
                if best_cost <= 1:
                    break

        if cache_key is not None:
            phase2_bundle_cache[cache_key] = dict(best_moves) if best_moves is not None else None
        return best_moves

    # --- Phase 1: Fleet-wide shadow price `lam` & future cohort risk estimation ---
    clean_rates: list[float] = []
    shared_fleet_clean: dict[tuple[str, str], list[tuple[int, float, int]]] = defaultdict(list)
    shared_other_by_ep: dict[tuple[str, str], list[tuple[list[float], int]]] = defaultdict(list)
    today_exposed_pairs: list[tuple[str, tuple[str, str], list[tuple[str, int]]]] = []
    today_exposed_by_ep: dict[tuple[str, str], list[str]] = defaultdict(list)

    for (did, ep), open_items in sorted(exp_by_pair.items()):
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

        in_today = dep_eligible[did]
        if in_today:
            today_exposed_pairs.append((did, ep, open_items))
            if ep[0] != "plain":
                today_exposed_by_ep[ep].append(did)

        s_idx = safe_latest_idx[ep]
        masks = cover_masks[ep]
        crit = dep["criticality"]
        eb = dep_elig_bits[did]
        wm = dep_win_mask[did]

        if s_idx >= next_idx:
            pinfo = dep_ep_pending.get((did, ep))
            sa, sb, ca, cb = _aggregate_exposures(day, open_items, adv_coeffs, None, aid_to_bit, pinfo)
            w_vec, disc_val, r7 = _build_w_vec_and_stats(crit, sa, sb, ca, cb)
            if in_today:
                pair_safe_stats[(did, ep)] = (w_vec, disc_val, r7)
            pend_eta = None
        elif next_idx >= newest_dom_from[ep]:
            cm = 0
            for aid, _ in open_items:
                cm |= aid_to_bit[aid]
            nm = masks[n - 1]
            if (cm & (~nm)) == 0:
                continue
            ep_advs = advs_by_ep.get(ep, ())
            pinfo = dep_ep_pending.get((did, ep))
            w_vec, disc_val, r7 = _pair_stats_for_target(
                day, crit, cm, nm, ep_advs, advisories, adv_coeffs, aid_to_bit, open_items, pinfo
            )
            pend_eta = _earliest_pending_eta(day, nm, ep_advs, pending_pub_day) if pending_pub_day else None
        else:
            continue

        if disc_val <= 0.0:
            continue

        est_k = 1
        if has_needs:
            pkgs = dep["packages"]
            target_probe = keys[s_idx if s_idx >= next_idx else n - 1]
            if in_today:
                holders = dep_rev[did].get(ep)
                if holders:
                    for h in holders:
                        h_edges = needs.get((h, pkgs[h]))
                        if h_edges:
                            for d_ep, rng in h_edges:
                                if d_ep == ep and not holds(target_probe, rng):
                                    est_k += 1
                                    break
            else:
                for other_ep, other_vk in pkgs.items():
                    if other_ep == ep:
                        continue
                    o_edges = needs.get((other_ep, other_vk))
                    if o_edges:
                        for d_ep, rng in o_edges:
                            if d_ep == ep and not holds(target_probe, rng):
                                est_k += 1
                                break

        p_team_rate = team_up_today.get(dep.get("team_id"), 1.0) if (in_today and team_up_today) else 1.0
        if ep[0] == "plain":
            if pend_eta is None and r7 > 0.0:
                per_slot = (r7 * p_team_rate) / est_k
                for _ in range(est_k):
                    clean_rates.append(per_slot)
        else:
            if pend_eta is None and r7 > 0.0:
                shared_fleet_clean[ep].append((wm, r7 * p_team_rate, est_k))
            if not in_today and (eb & ~1):
                shared_other_by_ep[ep].append((w_vec, eb))

    for ep in sorted(shared_fleet_clean):
        rem_items = list(shared_fleet_clean[ep])
        while rem_items:
            best_d = -1
            best_sum = -1.0
            best_k_sum = 0.0
            best_cnt = 0
            for d in range(7):
                bit = 1 << d
                s = 0.0
                ks = 0.0
                cnt = 0
                for wm, r7, ek in rem_items:
                    if wm & bit:
                        s += r7
                        ks += ek
                        cnt += 1
                if s > best_sum:
                    best_sum = s
                    best_d = d
                    best_k_sum = ks
                    best_cnt = cnt
            if best_sum <= 0.0:
                break
            avg_k = max(1, int(round(best_k_sum / best_cnt)))
            per_slot = best_sum / avg_k
            for _ in range(avg_k):
                clean_rates.append(per_slot)
            bit = 1 << best_d
            rem_items = [item for item in rem_items if not (item[0] & bit)]

    cap_idx = max(slots, int(round(_CAP_SLOTS_MULT * slots)))
    if len(clean_rates) > cap_idx:
        clean_rates.sort(reverse=True)
        lam = clean_rates[cap_idx]
    else:
        lam = 0.0
    mu0 = lam * _SUM_GAMMAS if lam > 0.0 else 0.0

    # --- Phase 2: Resolve best compatible bundle for every today-eligible exposed (did, ep) ---
    plain_bundles: list[tuple[str, dict, list[float], float, int | None]] = []
    shared_by_sig: dict[frozenset, list[tuple]] = defaultdict(list)
    fallback_bundles: list[tuple[float, str, dict]] = []
    dep_open_eps: dict[str, list[tuple[tuple[str, str], list[tuple[str, int]]]]] = defaultdict(list)

    empty_paid: set = set()
    for did, ep, open_items in today_exposed_pairs:
        dep_open_eps[did].append((ep, open_items))
        moves = _find_best_bundle(did, ep, open_items, slots, empty_paid, use_phase2_cache=True)
        if not moves:
            continue
        w_vec, disc_val, _, pend_eta = _eval_bundle_stats(did, moves)
        if disc_val <= 0.0:
            fallback_bundles.append((disc_val / len(moves), did, moves))
            continue
        if ep[0] == "plain":
            plain_bundles.append((did, moves, w_vec, disc_val, pend_eta))
        else:
            sig = frozenset(moves.items())
            shared_by_sig[sig].append((did, moves, w_vec, dep_elig_bits[did], disc_val, pend_eta))

    if plain_bundles:
        seen_pb: set[tuple[str, frozenset]] = set()
        dedup_pb = []
        for item in plain_bundles:
            key = (item[0], frozenset(item[1].items()))
            if key not in seen_pb:
                seen_pb.add(key)
                dedup_pb.append(item)
        plain_bundles = dedup_pb

    # Same-deployment plain bundle union when two bundles share a common package/client
    if has_needs and plain_bundles:
        by_did_pb: dict[str, list] = defaultdict(list)
        for item in plain_bundles:
            if len(item[1]) >= 2:
                by_did_pb[item[0]].append(item)
        extra_unions = []
        for did, items in by_did_pb.items():
            if len(items) < 2:
                continue
            running = dep_running[did]
            rev = dep_rev[did]
            m_len = min(len(items), 6)
            for i in range(m_len):
                m1 = items[i][1]
                for j in range(i + 1, m_len):
                    m2 = items[j][1]
                    shared_keys = m1.keys() & m2.keys()
                    if not shared_keys:
                        continue
                    if any(m1[k] != m2[k] for k in shared_keys):
                        continue
                    merged = {**m1, **m2}
                    if len(merged) <= slots and len(merged) > max(len(m1), len(m2)):
                        if _first_broken_fast(running, merged, needs, rev) is None:
                            wv, dv, _, pe = _eval_bundle_stats(did, merged)
                            if dv > 0.0:
                                extra_unions.append((did, merged, wv, dv, pe))
        if extra_unions:
            seen_pb = {(item[0], frozenset(item[1].items())) for item in plain_bundles}
            for item in extra_unions:
                key = (item[0], frozenset(item[1].items()))
                if key not in seen_pb:
                    seen_pb.add(key)
                    plain_bundles.append(item)

    clean_shared: dict[frozenset, list[tuple]] = {}
    for sig, entries in shared_by_sig.items():
        by_d: dict[str, tuple] = {}
        for entry in entries:
            did = entry[0]
            if did not in by_d or entry[4] > by_d[did][4]:
                by_d[did] = entry
        clean_shared[sig] = [by_d[d] for d in sorted(by_d)]

    all_sigs = sorted(clean_shared, key=lambda s: (len(s), sorted(s)))
    by_eco_sigs: dict[str, list[frozenset]] = defaultdict(list)
    for sig in all_sigs:
        eco = next(iter(sig))[0][0]
        by_eco_sigs[eco].append(sig)

    enriched_shared: dict[frozenset, list[tuple]] = {}
    for eco, eco_sigs in by_eco_sigs.items():
        for sig in eco_sigs:
            if len(sig) == 1:
                enriched_shared[sig] = list(clean_shared[sig])
                continue
            by_d: dict[str, tuple] = {e[0]: e for e in clean_shared[sig]}
            for sub in eco_sigs:
                if len(sub) < len(sig) and sub < sig:
                    for e in clean_shared[sub]:
                        did = e[0]
                        if did not in by_d:
                            by_d[did] = e
            enriched_shared[sig] = [by_d[d] for d in sorted(by_d)]

    # Shared-root star union candidates: when >= 2 signatures in the same ecosystem share
    # an (ep, vk) item (e.g., same vulnerable library with different clients), also emit
    # greedy prefix unions so the heap sees the true multi-client shared-slot leverage!
    if has_needs and all_sigs:
        item_to_sigs: dict[tuple[tuple[str, str], tuple], list[frozenset]] = defaultdict(list)
        for sig in all_sigs:
            for item in sig:
                item_to_sigs[item].append(sig)
        max_star = min(slots, 10)
        extra_stars: list[frozenset] = []
        for item in sorted(item_to_sigs):
            slist = item_to_sigs[item]
            if len(slist) < 2:
                continue
            # Rank overlapping signatures by total disc_val / len(sig) descending
            ranked_s = sorted(
                slist,
                key=lambda s: (-sum(e[4] for e in enriched_shared[s]) / len(s), len(s), sorted(s)),
            )
            cur_u = set(ranked_s[0])
            by_d: dict[str, tuple] = {e[0]: e for e in enriched_shared[ranked_s[0]]}
            for s_next in ranked_s[1:8]:
                new_u = cur_u | s_next
                if len(new_u) > max_star or len(new_u) == len(cur_u):
                    continue
                cur_u = new_u
                for e in enriched_shared[s_next]:
                    did = e[0]
                    if did not in by_d or e[4] > by_d[did][4]:
                        by_d[did] = e
                fs = frozenset(cur_u)
                if fs not in enriched_shared:
                    enriched_shared[fs] = [by_d[d] for d in sorted(by_d)]
                    extra_stars.append(fs)
        if extra_stars:
            all_sigs = sorted(enriched_shared, key=lambda s: (len(s), sorted(s)))

    def _other_mems_for_sig(sig: frozenset) -> list[tuple[list[float], int]]:
        eps = sorted({ep for ep, _ in sig})
        if len(eps) == 1:
            return shared_other_by_ep.get(eps[0], ())
        out = []
        for ep in eps:
            om = shared_other_by_ep.get(ep)
            if om:
                out.extend(om)
        return out

    def _pend_eta_for_mems(mems: list[tuple]) -> int | None:
        best: int | None = None
        for m in mems:
            pe = m[5]
            if pe is not None and (best is None or pe < best):
                best = pe
        return best

    # --- Phase 3: Unified Greedy Max-Heap Selection with Dynamic Cost-Drop & Unblock Refresh ---
    heap: list[tuple] = []
    seq = 0

    for did, moves, w_vec, disc_val, pend_eta in plain_bundles:
        c = len(moves)
        if c > slots:
            continue
        sc = _score_single_defer_bits(dep_elig_bits[did], w_vec, pend_eta, c * lam) / c
        tie = (did, sorted(moves.keys()), seq)
        seq += 1
        heapq.heappush(heap, (-sc, 1, tie, c, (did, moves, w_vec, pend_eta)))

    # Track live shared signatures indexed by each (ep, vk) so when a slot is paid,
    # overlapping signatures immediately re-score at their lower marginal cost!
    active_shared_sigs: dict[frozenset, list[tuple]] = {}
    sigs_by_item: dict[tuple[tuple[str, str], tuple], list[frozenset]] = defaultdict(list)

    for sig in all_sigs:
        mems = enriched_shared[sig]
        c = len(sig)
        if not mems:
            continue
        active_shared_sigs[sig] = mems
        for item in sig:
            sigs_by_item[item].append(sig)
        if c > slots:
            continue
        today_m = [(m[2], m[3]) for m in mems]
        other_m = _other_mems_for_sig(sig)
        pe = _pend_eta_for_mems(mems)
        sc = _score_batch_defer_bits(today_m, other_m, pe, lam, mu0, c) / c
        sig_key = tuple(sorted((ep, vk) for ep, vk in sig))
        tie = ("", sig_key, seq)
        seq += 1
        heapq.heappush(heap, (-sc, 0, tie, c, (sig, mems)))

    selected: list[tuple[str, str, str, str]] = []
    paid_shared: set[tuple[tuple[str, str], tuple]] = set()
    paid_shared_by_ep: dict[tuple[str, str], list[tuple]] = defaultdict(list)
    used_slots = 0

    has_bounded_fix = any(
        hi is not None for adv in advisories.values() for _, hi in adv["ranges"]
    )

    eligible_deps_by_ep: dict[tuple[str, str], list[str]] = defaultdict(list)
    for did in sorted(dep_running):
        for ep in dep_running[did]:
            if ep[0] != "plain":
                eligible_deps_by_ep[ep].append(did)

    def _commit_dep_moves(did: str, moves: dict) -> list[tuple[tuple[str, str], tuple]]:
        """Commit `moves` on `did` and update `used_slots` / `paid_shared` as single source of truth."""
        nonlocal used_slots
        _apply_moves_to_dep(did, moves, dep_running, dep_moved, dep_rev, needs, has_needs)
        newly_paid: list[tuple[tuple[str, str], tuple]] = []
        for ep, vk in sorted(moves.items()):
            selected.append((did, ep[0], ep[1], texts_by_ep[ep][key_to_idx[ep][vk]]))
            if ep[0] == "plain":
                used_slots += 1
            elif (ep, vk) not in paid_shared:
                paid_shared.add((ep, vk))
                paid_shared_by_ep[ep].append(vk)
                used_slots += 1
                newly_paid.append((ep, vk))
        return newly_paid

    def _piggyback_exposed_only(target_eps: list[tuple[str, str]]) -> None:
        """Fast 0-slot piggyback for EXPOSED deployments touching newly paid `target_eps`."""
        candidate_dids: set[str] = set()
        for ep in target_eps:
            for did in today_exposed_by_ep.get(ep, ()):
                candidate_dids.add(did)

        for did in sorted(candidate_dids):
            running = dep_running[did]
            moved = dep_moved[did]
            rev = dep_rev.get(did) if has_needs else None

            avail_paid: dict[tuple[str, str], list[tuple]] = {}
            for ep, cur_k in running.items():
                if ep[0] == "plain" or ep in moved:
                    continue
                pvs = paid_shared_by_ep.get(ep)
                if not pvs:
                    continue
                newer_pvs = [vk for vk in pvs if vk > cur_k]
                if newer_pvs:
                    newer_pvs.sort(reverse=True)
                    avail_paid[ep] = newer_pvs
            if not avail_paid:
                continue

            for ep in sorted(avail_paid):
                if ep in moved:
                    continue
                open_items = exp_by_pair.get((did, ep))
                if not open_items:
                    continue
                cur_mask = 0
                for aid, _ in open_items:
                    cur_mask |= aid_to_bit[aid]
                done_ep = False
                for vk in avail_paid[ep]:
                    t_idx = key_to_idx[ep][vk]
                    t_mask = cover_masks[ep][t_idx]
                    if (cur_mask & (~t_mask)) == 0:
                        continue
                    if has_needs and _first_broken_fast(running, {ep: vk}, needs, rev) is not None:
                        continue
                    _, dv, _, _ = _eval_bundle_stats(did, {ep: vk})
                    if dv >= 0.0:
                        _commit_dep_moves(did, {ep: vk})
                        done_ep = True
                        break
                if done_ep or not has_needs or len(avail_paid) < 2:
                    continue
                for vk in avail_paid[ep]:
                    t_idx = key_to_idx[ep][vk]
                    t_mask = cover_masks[ep][t_idx]
                    if (cur_mask & (~t_mask)) == 0:
                        continue
                    ok_bundle = None
                    stack = [({ep: vk}, set(moved) | {ep})]
                    steps = 0
                    while stack and steps < 24:
                        steps += 1
                        ch, fx = stack.pop()
                        prob = _first_broken_fast(running, ch, needs, rev)
                        if prob is None:
                            ok_bundle = ch
                            break
                        if len(ch) >= _MAX_BUNDLE_DEPTH:
                            continue
                        holder, _, dep_ep, rng, _ = prob
                        rep = dep_ep if dep_ep not in fx else holder
                        if rep in fx or rep not in avail_paid:
                            continue
                        for rvk in avail_paid[rep]:
                            if rep == dep_ep and not holds(rvk, rng):
                                continue
                            nch = dict(ch)
                            nch[rep] = rvk
                            stack.append((nch, fx | {rep}))
                    if ok_bundle is not None:
                        _, dv, _, _ = _eval_bundle_stats(did, ok_bundle)
                        if dv >= 0.0:
                            _commit_dep_moves(did, ok_bundle)
                            break

    def _piggyback_final_sweep() -> None:
        """Single full 0-slot sweep across all paid shared targets (exposed + stale unexposed)."""
        if not paid_shared_by_ep:
            return
        candidate_dids: set[str] = set()
        for ep in paid_shared_by_ep:
            for did in eligible_deps_by_ep.get(ep, ()):
                candidate_dids.add(did)

        for did in sorted(candidate_dids):
            running = dep_running[did]
            moved = dep_moved[did]
            rev = dep_rev.get(did) if has_needs else None

            avail_paid: dict[tuple[str, str], list[tuple]] = {}
            for ep, cur_k in running.items():
                if ep[0] == "plain" or ep in moved:
                    continue
                pvs = paid_shared_by_ep.get(ep)
                if not pvs:
                    continue
                newer_pvs = [vk for vk in pvs if vk > cur_k]
                if newer_pvs:
                    newer_pvs.sort(reverse=True)
                    avail_paid[ep] = newer_pvs
            if not avail_paid:
                continue

            # 1) Exposed 0-slot piggybacks (single & multi-package)
            for ep in sorted(avail_paid):
                if ep in moved:
                    continue
                open_items = exp_by_pair.get((did, ep))
                if not open_items:
                    continue
                cur_mask = 0
                for aid, _ in open_items:
                    cur_mask |= aid_to_bit[aid]
                done_ep = False
                for vk in avail_paid[ep]:
                    t_idx = key_to_idx[ep][vk]
                    t_mask = cover_masks[ep][t_idx]
                    if (cur_mask & (~t_mask)) == 0:
                        continue
                    if has_needs and _first_broken_fast(running, {ep: vk}, needs, rev) is not None:
                        continue
                    _, dv, _, _ = _eval_bundle_stats(did, {ep: vk})
                    if dv >= 0.0:
                        _commit_dep_moves(did, {ep: vk})
                        done_ep = True
                        break
                if done_ep or not has_needs or len(avail_paid) < 2:
                    continue
                for vk in avail_paid[ep]:
                    t_idx = key_to_idx[ep][vk]
                    t_mask = cover_masks[ep][t_idx]
                    if (cur_mask & (~t_mask)) == 0:
                        continue
                    ok_bundle = None
                    stack = [({ep: vk}, set(moved) | {ep})]
                    steps = 0
                    while stack and steps < 24:
                        steps += 1
                        ch, fx = stack.pop()
                        prob = _first_broken_fast(running, ch, needs, rev)
                        if prob is None:
                            ok_bundle = ch
                            break
                        if len(ch) >= _MAX_BUNDLE_DEPTH:
                            continue
                        holder, _, dep_ep, rng, _ = prob
                        rep = dep_ep if dep_ep not in fx else holder
                        if rep in fx or rep not in avail_paid:
                            continue
                        for rvk in avail_paid[rep]:
                            if rep == dep_ep and not holds(rvk, rng):
                                continue
                            nch = dict(ch)
                            nch[rep] = rvk
                            stack.append((nch, fx | {rep}))
                    if ok_bundle is not None:
                        _, dv, _, _ = _eval_bundle_stats(did, ok_bundle)
                        if dv >= 0.0:
                            _commit_dep_moves(did, ok_bundle)
                            break

            # 2) Unexposed stale 0-slot piggybacks (newest-safe, guarded on has_bounded_fix)
            if has_bounded_fix:
                safe_paid_moves: dict[tuple[str, str], tuple] = {}
                for ep in sorted(avail_paid):
                    if ep in moved or (did, ep) in exp_by_pair:
                        continue
                    s_idx = safe_latest_idx[ep]
                    n = len(keys_by_ep[ep])
                    if s_idx != n - 1:
                        continue
                    newest_k = keys_by_ep[ep][s_idx]
                    if newest_k in avail_paid[ep]:
                        safe_paid_moves[ep] = newest_k
                if safe_paid_moves:
                    if not has_needs:
                        _commit_dep_moves(did, safe_paid_moves)
                    elif _first_broken_fast(running, safe_paid_moves, needs, rev) is None:
                        _commit_dep_moves(did, safe_paid_moves)
                    else:
                        for ep, vk in sorted(safe_paid_moves.items()):
                            if ep not in moved and _first_broken_fast(running, {ep: vk}, needs, rev) is None:
                                _commit_dep_moves(did, {ep: vk})

    def _refresh_dep_plain_exposures(did: str, unblocked_deps: set[tuple[str, str]]) -> None:
        """After committing plain moves on `did`, re-resolve exposed plain packages they directly required."""
        nonlocal seq
        if not has_needs or not unblocked_deps:
            return
        moved = dep_moved[did]
        rem_slots = slots - used_slots
        if rem_slots <= 0:
            return
        for ep, open_items in dep_open_eps.get(did, ()):
            if ep[0] != "plain" or ep in moved or ep not in unblocked_deps:
                continue
            moves = _find_best_bundle(did, ep, open_items, rem_slots, paid_shared)
            if not moves:
                continue
            c = len(moves)
            if c > rem_slots:
                continue
            w_vec, disc_val, _, pend_eta = _eval_bundle_stats(did, moves)
            if disc_val <= 0.0:
                fallback_bundles.append((disc_val / c, did, moves))
                continue
            sc = _score_single_defer_bits(dep_elig_bits[did], w_vec, pend_eta, c * lam) / c
            tie = (did, sorted(moves.keys()), seq)
            seq += 1
            heapq.heappush(heap, (-sc, 1, tie, c, (did, moves, w_vec, pend_eta)))

    def _notify_shared_cost_drop(new_items: list[tuple[tuple[str, str], tuple]]) -> None:
        """When new shared items are paid, immediately re-push overlapping shared bundles at lower cost."""
        nonlocal seq
        rem_slots = slots - used_slots
        impacted: set[frozenset] = set()
        for item in new_items:
            for sig in sigs_by_item.get(item, ()):
                if sig in active_shared_sigs:
                    impacted.add(sig)
        for sig in sorted(impacted, key=lambda s: (len(s), sorted(s))):
            mems = active_shared_sigs.get(sig)
            if not mems:
                continue
            rem_mems = [
                m for m in mems
                if not any(p in dep_moved[m[0]] for p in m[1])
            ]
            if not rem_mems:
                active_shared_sigs.pop(sig, None)
                continue
            actual_sig = frozenset((ep, vk) for m in rem_mems for ep, vk in m[1].items())
            dc = sum(1 for it in actual_sig if it not in paid_shared)
            if dc > rem_slots:
                continue
            if dc == 0:
                dsc = 1e30
            else:
                today_m = [(m[2], m[3]) for m in rem_mems]
                other_m = _other_mems_for_sig(actual_sig)
                pe = _pend_eta_for_mems(rem_mems)
                dsc = _score_batch_defer_bits(today_m, other_m, pe, lam, mu0, dc) / dc
            sig_key = tuple(sorted((ep, vk) for ep, vk in sig))
            tie2 = ("", sig_key, seq)
            seq += 1
            heapq.heappush(heap, (-dsc, 0, tie2, dc, (sig, rem_mems)))

    while heap and used_slots < slots:
        rem_slots = slots - used_slots

        # Exact small-budget tail knapsack check when rem_slots <= 4:
        # Compare top popped candidates (up to 10 valid fitting items) so a high-total-surplus
        # 2-, 3-, or 4-slot bundle is not edged out by a single 1-slot item + weak filler!
        if 2 <= rem_slots <= 4 and len(heap) >= 2:
            tail_items = []
            put_back = []
            seen_plain_did_eps: set[tuple[str, frozenset]] = set()
            seen_shared_sigs: set[frozenset] = set()
            pop_limit = 24
            while heap and len(tail_items) < 10 and pop_limit > 0:
                pop_limit -= 1
                entry = heapq.heappop(heap)
                n_sc, kd, ti, cc, pl = entry
                if kd == 1:
                    d_id, mvs, wv, pe = pl
                    if any(p in dep_moved[d_id] for p in mvs):
                        continue
                    ck = len(mvs)
                    if ck > rem_slots:
                        continue
                    pk = (d_id, frozenset(mvs.items()))
                    if pk in seen_plain_did_eps:
                        continue
                    if has_needs and _first_broken_fast(dep_running[d_id], mvs, needs, dep_rev[d_id]) is not None:
                        continue
                    seen_plain_did_eps.add(pk)
                    tail_items.append((ck, -n_sc * ck, entry, d_id, frozenset(mvs.keys())))
                else:
                    sg, ms = pl
                    if sg not in active_shared_sigs or sg in seen_shared_sigs:
                        continue
                    rm = [
                        m for m in ms
                        if not any(p in dep_moved[m[0]] for p in m[1])
                        and (not has_needs or _first_broken_fast(dep_running[m[0]], m[1], needs, dep_rev[m[0]]) is None)
                    ]
                    if not rm:
                        active_shared_sigs.pop(sg, None)
                        continue
                    actual_sg = frozenset((ep, vk) for m in rm for ep, vk in m[1].items())
                    ck = sum(1 for it in actual_sg if it not in paid_shared)
                    if ck == 0:
                        # Free action — execute immediately outside tail DP!
                        put_back.append((n_sc, 0, ti, 0, (sg, rm)))
                        break
                    if ck > rem_slots:
                        continue
                    if len(rm) < len(ms) or ck != cc:
                        tm = [(m[2], m[3]) for m in rm]
                        om = _other_mems_for_sig(actual_sg)
                        pe = _pend_eta_for_mems(rm)
                        sc_v = _score_batch_defer_bits(tm, om, pe, lam, mu0, ck) / ck
                        entry = (-sc_v, 0, ti, ck, (sg, rm))
                        n_sc = -sc_v
                    seen_shared_sigs.add(sg)
                    tail_items.append((ck, -n_sc * ck, entry, "", frozenset()))
            if put_back:
                for _, _, e, _, _ in tail_items:
                    heapq.heappush(heap, e)
                neg_sc, kind, tie, cached_c, payload = put_back[0]
            elif len(tail_items) >= 2 and any(it[0] >= 2 for it in tail_items):
                # Small exact subset search over up to 10 items with total cost <= rem_slots
                best_val = -1e30
                best_mask = 0
                n_t = len(tail_items)

                def _dp(idx_i: int, used_c: int, cur_v: float, mask: int, used_plain: set):
                    nonlocal best_val, best_mask
                    if cur_v > best_val:
                        best_val = cur_v
                        best_mask = mask
                    if idx_i >= n_t or used_c >= rem_slots:
                        return
                    ck, tot_v, _, d_id, p_set = tail_items[idx_i]
                    if used_c + ck <= rem_slots and tot_v > 0.0:
                        if not d_id or not any((d_id, p) in used_plain for p in p_set):
                            if d_id:
                                for p in p_set:
                                    used_plain.add((d_id, p))
                            _dp(idx_i + 1, used_c + ck, cur_v + tot_v, mask | (1 << idx_i), used_plain)
                            if d_id:
                                for p in p_set:
                                    used_plain.remove((d_id, p))
                    _dp(idx_i + 1, used_c, cur_v, mask, used_plain)

                _dp(0, 0, 0.0, 0, set())
                # Push chosen item(s) back with highest priority (keeping non-chosen back in heap too)
                chosen_first = None
                for idx_i, (_, _, e, _, _) in enumerate(tail_items):
                    if best_mask & (1 << idx_i):
                        if chosen_first is None:
                            chosen_first = e
                        else:
                            heapq.heappush(heap, e)
                    else:
                        heapq.heappush(heap, e)
                if chosen_first is not None:
                    neg_sc, kind, tie, cached_c, payload = chosen_first
                else:
                    neg_sc, kind, tie, cached_c, payload = heapq.heappop(heap)
            else:
                for _, _, e, _, _ in tail_items:
                    heapq.heappush(heap, e)
                if not heap:
                    break
                neg_sc, kind, tie, cached_c, payload = heapq.heappop(heap)
        else:
            neg_sc, kind, tie, cached_c, payload = heapq.heappop(heap)

        rem_slots = slots - used_slots

        if kind == 1:
            did, moves, w_vec, pend_eta = payload
            moved = dep_moved[did]
            if any(p in moved for p in moves):
                continue
            c = len(moves)
            if c > rem_slots:
                continue
            if has_needs and _first_broken_fast(dep_running[did], moves, needs, dep_rev[did]) is not None:
                continue
            unblocked: set[tuple[str, str]] = set()
            if has_needs:
                run = dep_running[did]
                for p in moves:
                    old_edges = needs.get((p, run[p]))
                    if old_edges:
                        for d_ep, _ in old_edges:
                            if d_ep not in moves:
                                unblocked.add(d_ep)
            _commit_dep_moves(did, moves)
            if used_slots < slots and unblocked:
                _refresh_dep_plain_exposures(did, unblocked)
        else:
            sig, mems = payload
            if sig not in active_shared_sigs:
                continue

            rem_mems = []
            for m in mems:
                did, moves_d = m[0], m[1]
                moved = dep_moved[did]
                if any(p in moved for p in moves_d):
                    continue
                if has_needs and _first_broken_fast(dep_running[did], moves_d, needs, dep_rev[did]) is not None:
                    continue
                rem_mems.append(m)

            if not rem_mems:
                active_shared_sigs.pop(sig, None)
                continue

            actual_sig = frozenset((ep, vk) for m in rem_mems for ep, vk in m[1].items())
            c_new = sum(1 for item in actual_sig if item not in paid_shared)
            if c_new > rem_slots:
                continue

            if c_new == 0:
                active_shared_sigs.pop(sig, None)
                for m in rem_mems:
                    did, moves_d = m[0], m[1]
                    if not any(p in dep_moved[did] for p in moves_d):
                        if not has_needs or _first_broken_fast(dep_running[did], moves_d, needs, dep_rev[did]) is None:
                            _commit_dep_moves(did, moves_d)
                continue

            if len(rem_mems) < len(mems) or c_new != cached_c:
                today_m = [(m[2], m[3]) for m in rem_mems]
                other_m = _other_mems_for_sig(actual_sig)
                pe = _pend_eta_for_mems(rem_mems)
                new_sc = _score_batch_defer_bits(today_m, other_m, pe, lam, mu0, c_new) / c_new
                if heap and new_sc < -heap[0][0]:
                    heapq.heappush(heap, (-new_sc, 0, tie, c_new, (sig, rem_mems)))
                    continue

            active_shared_sigs.pop(sig, None)
            new_items = []
            new_eps = []
            for m in rem_mems:
                did, moves_d = m[0], m[1]
                if any(p in dep_moved[did] for p in moves_d):
                    continue
                if has_needs and _first_broken_fast(dep_running[did], moves_d, needs, dep_rev[did]) is not None:
                    continue
                add_c = sum(1 for ep, vk in moves_d.items() if (ep, vk) not in paid_shared)
                if used_slots + add_c > slots:
                    continue
                paid_now = _commit_dep_moves(did, moves_d)
                for it in paid_now:
                    new_items.append(it)
                    new_eps.append(it[0])
            if new_eps:
                _piggyback_exposed_only(new_eps)
                if used_slots < slots:
                    _notify_shared_cost_drop(new_items)

    # Single full 0-slot piggyback sweep across all paid shared slots (exposed + stale unexposed)
    _piggyback_final_sweep()

    # --- Phase 4: Strict Rule 4 Closure Guarantee (only if slots remain!) ---
    if used_slots < slots and fallback_bundles:
        fallback_bundles.sort(key=lambda x: (-x[0], x[1], sorted(x[2].keys())))
        for _, did, moves in fallback_bundles:
            if used_slots >= slots:
                break
            moved = dep_moved[did]
            if any(p in moved for p in moves):
                continue
            add_c = sum(
                1 for ep, vk in moves.items()
                if ep[0] == "plain" or (ep, vk) not in paid_shared
            )
            if used_slots + add_c > slots:
                continue
            if has_needs and _first_broken_fast(dep_running[did], moves, needs, dep_rev[did]) is not None:
                continue
            paid_now = _commit_dep_moves(did, moves)
            if paid_now:
                _piggyback_exposed_only([it[0] for it in paid_now])

    if used_slots < slots:
        latest_fix: dict[str, object] = {}
        # Memoize exact Rule-4 infeasibility proofs across identical (eco-state, target-keys)
        # so unfixable max-volume dependency traps never exhaust SearchBudget!
        infeasible_r4: set[tuple] = set()
        adv_tkeys_cache: dict[tuple[str, object], tuple] = {}
        eco_state_cache: dict[tuple[str, str], tuple] = {}
        eco_paid_cache: dict[str, tuple] = {}
        while used_slots < slots:
            before = len(selected)
            rem_now = slots - used_slots
            for did, ep, open_items in today_exposed_pairs:
                if used_slots >= slots:
                    break
                if ep in dep_moved[did]:
                    continue
                cur = dep_running[did][ep]
                keys = keys_by_ep.get(ep, ())
                if not keys or keys[-1] <= cur:
                    continue
                eco = ep[0]
                eco_run_sig = None
                eco_mov_sig = None
                eco_paid_sig = None
                tried_tkeys: set[tuple] = set()
                for aid, _ in open_items:
                    if aid not in latest_fix:
                        latest_fix[aid] = last_fix(keys, advisories[aid]["ranges"])
                    lf = latest_fix[aid]
                    if lf is None or lf <= cur:
                        continue
                    adv_ranges = advisories[aid]["ranges"]
                    if not has_needs:
                        t_key = first_fix(keys, cur, adv_ranges)
                        if t_key is None:
                            continue
                        moves = {ep: t_key}
                    else:
                        tk_key = (aid, cur)
                        t_keys = adv_tkeys_cache.get(tk_key)
                        if t_keys is None:
                            idx0 = bisect.bisect_right(keys, cur)
                            t_keys = tuple(
                                k for k in keys[idx0:]
                                if not any((lo is None or lo <= k) and (hi is None or k < hi) for lo, hi in adv_ranges)
                            )
                            adv_tkeys_cache[tk_key] = t_keys
                        if not t_keys or t_keys in tried_tkeys:
                            continue
                        tried_tkeys.add(t_keys)
                        if eco_run_sig is None:
                            es_k = (did, eco)
                            cached_es = eco_state_cache.get(es_k)
                            if cached_es is None:
                                run_d = dep_running[did]
                                mov_d = dep_moved[did]
                                cached_es = (
                                    tuple(sorted((p, v) for p, v in run_d.items() if p[0] == eco)),
                                    tuple(sorted(p for p in mov_d if p[0] == eco)),
                                )
                                eco_state_cache[es_k] = cached_es
                            eco_run_sig, eco_mov_sig = cached_es
                            eco_paid_sig = eco_paid_cache.get(eco)
                            if eco_paid_sig is None:
                                eco_paid_sig = (
                                    () if eco == "plain"
                                    else tuple(sorted((p, v) for p, v in paid_shared if p[0] == eco))
                                )
                                eco_paid_cache[eco] = eco_paid_sig
                        proof_key = (ep, t_keys, eco_run_sig, eco_mov_sig, eco_paid_sig, rem_now)
                        if proof_key in infeasible_r4:
                            continue
                        moves = closing_set(
                            dep_running[did],
                            dep_moved[did],
                            needs,
                            releases,
                            ep,
                            t_keys,
                            slots - used_slots,
                            paid_shared,
                            fewest=False,
                        )
                        if moves is None:
                            infeasible_r4.add(proof_key)
                    if moves:
                        paid_now = _commit_dep_moves(did, moves)
                        eco_state_cache.pop((did, eco), None)
                        if paid_now:
                            eco_paid_cache.pop(eco, None)
                            _piggyback_exposed_only([it[0] for it in paid_now])
                            eco_state_cache.clear()
                        rem_now = slots - used_slots
                        break
            if len(selected) == before:
                break

    # --- Phase 5: Proactive Spare-Slot Hygiene (guarded on has_bounded_fix & Rule 3) ---
    if used_slots < slots and has_bounded_fix:
        pkg_installs: dict[tuple[str, str], int] = defaultdict(int)
        for dep in deployments.values():
            for ep in dep["packages"]:
                pkg_installs[ep] += 1

        shared_proactive: dict[tuple[str, str], list[tuple[int, str]]] = defaultdict(list)
        plain_proactive: list[tuple[int, str, tuple[str, str], tuple]] = []

        for did in sorted(dep_running):
            running = dep_running[did]
            moved = dep_moved[did]
            rev = dep_rev.get(did) if has_needs else None
            crit = deployments[did]["criticality"]
            eb = dep_elig_bits[did]
            wait = _HORIZON
            for d in range(1, _HORIZON):
                if eb & (1 << d):
                    wait = d
                    break
            for ep, cur_key in running.items():
                if ep in moved or (did, ep) in exp_by_pair:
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
                target_k = keys[s_idx]
                if has_needs and _first_broken_fast(running, {ep: target_k}, needs, rev) is not None:
                    continue
                p_team_p = team_up_today.get(deployments[did].get("team_id"), 1.0) if team_up_today else 1.0
                pinfo_p = dep_ep_pending.get((did, ep))
                p_need_p = pinfo_p[0] if pinfo_p is not None else 1.0
                score = crit * wait * pkg_installs[ep] * (n - next_idx) * p_team_p * p_need_p
                if ep[0] == "plain":
                    plain_proactive.append((score, did, ep, target_k))
                else:
                    shared_proactive[ep].append((score, did))

        pro_actions = []
        for sc, did, ep, tk in plain_proactive:
            pro_actions.append((sc, 1, (did, ep[0], ep[1]), (did, ep, tk)))
        for ep, items in shared_proactive.items():
            tk = keys_by_ep[ep][-1]
            pro_actions.append(
                (sum(sc for sc, _ in items), 0, ("", ep[0], ep[1]), (ep, tk, [d for _, d in items]))
            )
        pro_actions.sort(key=lambda x: (-x[0], x[1], x[2]))
        for _, kind, _, payload in pro_actions:
            if used_slots >= slots:
                break
            if kind == 1:
                did, ep, tk = payload
                if ep in dep_moved[did]:
                    continue
                if has_needs and _first_broken_fast(dep_running[did], {ep: tk}, needs, dep_rev[did]) is not None:
                    continue
                _commit_dep_moves(did, {ep: tk})
            else:
                ep, tk, dids = payload
                is_new_slot = (ep, tk) not in paid_shared
                if is_new_slot and used_slots + 1 > slots:
                    continue
                for did in dids:
                    if ep in dep_moved[did]:
                        continue
                    if has_needs and _first_broken_fast(dep_running[did], {ep: tk}, needs, dep_rev[did]) is not None:
                        continue
                    _commit_dep_moves(did, {ep: tk})

    if has_needs and selected:
        # Final defensive Rule-3 check via shared app.rules.broken on touched deployments
        for did, moved_set in dep_moved.items():
            if moved_set and broken(dep_running[did], moved_set, needs) is not None:
                selected = [u for u in selected if u[0] != did]

    return selected
