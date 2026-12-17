"""Exact simultaneous upgrade checks on parsed ecosystem version keys."""
from bisect import bisect_left
from contextlib import contextmanager
from contextvars import ContextVar
import logging
from time import thread_time_ns

from .versions import parse


_budget = ContextVar("search_budget", default=None)


class SearchBudget:
    """Total CPU spent by rule 4 in a plan request, including its guard."""
    def __init__(self):
        self.remaining = 300_000_000
        self.hits = 0
        self.required = False
        self.cache = {}


@contextmanager
def search_budget():
    budget = SearchBudget()
    token = _budget.set(budget)
    try:
        yield budget
    finally:
        _budget.reset(token)


def survivors(running, moved, needs, releases):
    """Remove impossible moves to a fixed point before any branching.

    The current installation remains an option even if it already has a
    broken edge elsewhere. Only candidates that move must meet every edge.
    """
    possible = {p: [v] + ([] if p in moved else
                          [k for k, _, _ in releases.get(p, ()) if k > v])
                for p, v in running.items()}

    def supported(dep, lo, hi):
        values = possible.get(dep)
        if not values:
            return False
        i = 0 if lo is None else bisect_left(values, lo)
        return i < len(values) and (hi is None or values[i] < hi)

    changed = True
    while changed:
        changed = False
        for p, values in possible.items():
            if len(values) == 1:
                continue
            keep = [values[0]]
            for v in values[1:]:
                edges = needs(p, v) if callable(needs) else needs.get((p, v), ())
                if not edges or all(supported(q, lo, hi) for q, (lo, hi) in edges):
                    keep.append(v)
            if len(keep) != len(values):
                possible[p] = keep
                changed = True
    return possible


def holds(key, bounds):
    lo, hi = bounds
    return key is not None and (lo is None or lo <= key) and (hi is None or key < hi)


def broken(running, moved, needs):
    """Check both ends of changed edges in the resulting deployment."""
    lookup = callable(needs)
    for pkg, key in running.items():
        edges = needs(pkg, key) if lookup else needs.get((pkg, key), ())
        for dep, bounds in edges:
            if pkg in moved or dep in moved:
                actual = running.get(dep)
                if not holds(actual, bounds):
                    return pkg, key, dep, bounds, actual
    return None


def slot_cost(upgrades):
    """Output tuples. Aliases of the same shared target pay only once."""
    plain = 0
    shared = set()
    for _, eco, name, text in upgrades:
        if eco == "plain":
            plain += 1
        else:
            shared.add((eco, name, parse(eco, text)))
    return plain + len(shared)


def requirements(deployments, releases):
    """Include installed versions even after their releases were withdrawn."""
    needs = {(p, k): edges for p, rows in releases.items() for k, _, edges in rows if edges}
    for dep in deployments.values():
        for p, edges in dep.get("requirements", {}).items():
            if edges:
                needs[p, dep["packages"][p]] = edges
    return needs


def closing_set(running, moved, needs, releases, key, targets, remaining, paid=(), *, fewest=False):
    """Return additional moves for one eligible deployment, or None.

    running already includes moved. targets contains parsed version keys.
    paid contains (package, version key) pairs of shared targets. Every
    violation touches a fixed endpoint, so any repair must move its other
    endpoint. Recursion fixes one more package and slots never decrease.
    """
    if key in moved or key not in running or remaining < 0:
        return None
    budget = _budget.get()
    if budget and budget.hits and not budget.required:
        # Optional planning stops here. The service guard independently
        # completes the proposal and must still prove rule 4.
        return None
    start = thread_time_ns()
    try:
        # Extensions start from a legal partial plan. No constraint crosses
        # ecosystems, so unrelated packages cannot be part of a minimal repair.
        if not remaining:
            if key[0] == "plain":
                return None
            targets = [v for v in targets if (key, v) in paid]
            if not targets:
                return None
        eco = key[0]
        running = {p: v for p, v in running.items() if p[0] == eco}
        moved = frozenset(p for p in moved if p[0] == eco)
        stamp = (tuple(running.items()), moved)
        choices = budget.cache.get(stamp) if budget else None
        if choices is None:
            choices = survivors(running, moved, needs, releases)
            if budget and len(budget.cache) < 600:
                budget.cache[stamp] = choices
        if len(choices[key]) <= 1:
            return None
        if not remaining:
            choices = {p: values[:1] + [v for v in values[1:] if (p, v) in paid]
                       for p, values in choices.items()}
        return _search(running, moved, needs, choices, key, targets, remaining, paid, fewest)
    finally:
        if budget:
            budget.remaining -= thread_time_ns() - start
            if budget.remaining <= 0 and not budget.hits:
                budget.hits = 1
                logging.warning("rule4_budget_hit=1")


def _search(running, moved, needs, choices, key, targets, remaining, paid, fewest):
    fixed = set(moved)
    state = dict(running)
    choice = {}
    best = None
    visits = 0
    memo = set()
    domains = {}
    incoming = {}
    effects = {}

    def edges(p, v):
        return needs(p, v) if callable(needs) else needs.get((p, v), ())

    def index():
        for p, current in running.items():
            if p in moved:
                continue
            versions = choices[p]
            domains[p] = versions
            for i, v in enumerate(versions):
                for q, bounds in edges(p, v):
                    incoming.setdefault(q, []).append((p, i, bounds))

    def effect(p, v):
        # Bit i in a neighbor's mask means version i can coexist with (p,v).
        # Intersect both directions. A missing required package cannot be added.
        if (p, v) not in effects:
            masks = {}
            for q, (lo, hi) in edges(p, v):
                if q not in running:
                    return None
                if q in domains:
                    values = domains[q]
                    start = 0 if lo is None else bisect_left(values, lo)
                    end = len(values) if hi is None else bisect_left(values, hi)
                    masks[q] = (1 << end) - (1 << start)
            for q, i, bounds in incoming.get(p, ()):
                if not holds(v, bounds):
                    masks[q] = masks.get(q, -1) & ~(1 << i)
            effects[p, v] = masks
        return effects[p, v]

    def redundant(left):
        # Future feasibility depends only on the fixed set, remaining cost
        # and which choices remain compatible at the boundary. Different
        # interval spellings and paths to the same frontier share this state.
        possible = {}
        for p in fixed:
            if any(q in fixed and not holds(state[q], bounds) for q, bounds in edges(p, state[p])):
                return True
            masks = effect(p, state[p])
            if masks is None:
                return True
            for q, mask in masks.items():
                if q in fixed:
                    continue
                allowed = possible.get(q, (1 << len(domains[q])) - 1) & mask
                if not allowed:
                    return True
                possible[q] = allowed
        marker = frozenset(fixed), left, frozenset(possible.items())
        if marker in memo:
            return True
        memo.add(marker)
        return False

    def visit(pkg, version, left):
        nonlocal best, visits
        visits += 1
        if visits == 16:
            index()
        if best is not None and len(choice) + 1 >= len(best):
            return False
        left -= pkg[0] == "plain" or (pkg, version) not in paid
        if left < 0:
            return False
        fixed.add(pkg)
        state[pkg] = choice[pkg] = version
        issue = broken(state, fixed, needs)
        if issue is None:
            best = choice.copy()
            stop = not fewest or len(best) == 1
        else:
            stop = False
            owner, _, dep, bounds, _ = issue
            repair = dep if dep not in fixed else owner
            if (repair in running and repair not in fixed
                    and (visits < 16 or not redundant(left))):
                for target in choices[repair][1:]:
                    if repair == dep and not holds(target, bounds):
                        continue
                    if visit(repair, target, left):
                        stop = True
                        break
        state[pkg] = running[pkg]
        del choice[pkg]
        fixed.remove(pkg)
        return stop

    available = set(choices[key][1:])
    try:
        for target in targets:
            if target in available and visit(key, target, remaining):
                break
        return best
    finally:
        # Break the recursive closure's self-reference at request time.
        visit = None
