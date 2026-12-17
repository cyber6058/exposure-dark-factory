"""Section 14 reference policy and independent plan constraints."""
from .rules import broken, closing_set, requirements, holds
from bisect import bisect_left, bisect_right, insort


def contains(ranges, version):
    return any((lo is None or lo <= version) and (hi is None or version < hi)
               for lo, hi in ranges)


def first_fix(versions, current, ranges):
    index = bisect_right(versions, current)
    while index < len(versions):
        candidate = versions[index]
        for lo, hi in ranges:
            if (lo is None or lo <= candidate) and (hi is None or candidate < hi):
                if hi is None:
                    return None
                index = bisect_left(versions, hi, index + 1)
                break
        else:
            return candidate
    return None


def last_fix(versions, ranges):
    """Newest release outside the union. Jump back over each covering range."""
    end = len(versions)
    while end:
        candidate = versions[end - 1]
        for lo, hi in ranges:
            if (lo is None or lo <= candidate) and (hi is None or candidate < hi):
                if lo is None:
                    return None
                end = bisect_left(versions, lo, 0, end)
                break
        else:
            return candidate
    return None


def slot(did, pkg, key):
    return (did if pkg[0] == "plain" else None, pkg, key)


def eligible(dep, day):
    return not dep["frozen"] and day % 7 in dep["windows"]


def _fixes(keys, current, ranges):
    return (v for v in keys[bisect_right(keys, current):] if not contains(ranges, v))


class Selection:
    """A partial plan and the complete prospective state of each deployment."""

    def __init__(self, day, slots, deployments, releases, advisories):
        self.day = day
        self.slots = slots
        self.releases = releases
        self.advisories = advisories
        self.needs = requirements(deployments, releases)
        self.keys = {p: [k for k, _, _ in rows] for p, rows in releases.items()}
        self.text = {p: {k: t for k, t, _ in rows} for p, rows in releases.items()}
        self.running = {d: dep["packages"].copy() for d, dep in deployments.items()
                        if eligible(dep, day)}
        self.moved = {d: set() for d in self.running}
        self.shared = {}
        self.paid = set()
        self.output = []
        self.compatible = {d: {} for d in self.running}

    def add(self, did, changes):
        self.compatible[did].clear()
        for p, v in changes.items():
            if p[0] == "plain":
                self.slots -= 1
            elif (p, v) not in self.paid:
                self.slots -= 1
                self.paid.add((p, v))
                insort(self.shared.setdefault(p, []), v)
            self.moved[did].add(p)
            self.running[did][p] = v
            self.output.append((did, *p, self.text[p][v]))

    def fix(self, did, aid, pkg, single=False, fewest=False):
        running = self.running[did]
        current = running[pkg]
        ranges = self.advisories[aid]["ranges"]
        versions = (self.keys if self.slots else self.shared).get(pkg, ())
        target = first_fix(versions, current, ranges)
        if target is None:
            return None
        if not self.needs:
            return {pkg: target}
        if single:
            # Once all slots are paid, that shared target list cannot grow.
            # Other deployments never affect edge compatibility on this one.
            cache = self.compatible[did]
            entry = pkg, bool(self.slots)
            if entry not in cache:
                incoming = [bounds for p, k in running.items()
                            for q, bounds in self.needs.get((p, k), ()) if q == pkg]
                cache[entry] = [
                    v for v in versions if v > current
                    and all(holds(v, bounds) for bounds in incoming)
                    and all(holds(running.get(q), bounds)
                            for q, bounds in self.needs.get((pkg, v), ()))]
            target = first_fix(cache[entry], current, ranges)
            return {pkg: target} if target is not None else None
        choices = _fixes(versions, current, ranges)
        return closing_set(running, self.moved[did], self.needs, self.releases,
                           pkg, choices, self.slots, self.paid, fewest=fewest)

    def candidates(self, exposures):
        latest = {}
        for exp in exposures:
            if exp.get("accepted_until") is not None:
                continue
            did, aid = exp["deployment_id"], exp["advisory_id"]
            if did not in self.running:
                continue
            adv = self.advisories[aid]
            p = adv["ecosystem"], adv["package"]
            if p in self.moved[did]:
                continue
            if aid not in latest:
                latest[aid] = last_fix(self.keys.get(p, ()), adv["ranges"])
            if latest[aid] is not None and latest[aid] > self.running[did][p]:
                yield did, aid, p, exp["fix_by"]


def plan(day, slots, deployments, releases, advisories, exposures, outcomes=()):
    """Stage 3 §14. Repeat single-move walks, then add a minimum-size bundle."""
    if not slots:
        return []
    state = Selection(day, slots, deployments, releases, advisories)
    ranked = []
    for did, aid, p, due in state.candidates(exposures):
        adv = advisories[aid]
        weight = deployments[did]["criticality"] * adv["severity"]
        if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
            weight *= 10
        ranked.append((-weight * (5 if day > due else 1), did, aid, p))
    ranked.sort()
    while ranked:
        changed = False
        retry = []
        for row in ranked:
            _, did, aid, pkg = row
            if pkg in state.moved[did]:
                continue
            move = state.fix(did, aid, pkg, single=True)
            if move:
                state.add(did, move)
                changed = True
            else:
                retry.append(row)
        ranked = retry
        if changed:
            continue
        for i, (_, did, aid, pkg) in enumerate(ranked):
            move = state.fix(did, aid, pkg, fewest=True)
            if move:
                state.add(did, move)
                # A later feasible extension would also have been feasible
                # earlier, including all intervening moves on its deployment.
                # Discard only the prefix proven impossible by exact search.
                ranked = ranked[i + 1:]
                break
        else:
            break
    return state.output


def guard(proposed, day, slots, deployments, releases, advisories, exposures):
    """Preserve valid order, drop conflicting moves, then check exact rule 4."""
    if not slots:
        return []
    state = Selection(day, slots, deployments, releases, advisories)
    lookup = {p: {t: k for k, t, _ in rows} for p, rows in releases.items()}
    seen, charges, accepted = set(), set(), []
    groups = {}
    for item in proposed:
        if not isinstance(item, (tuple, list)) or len(item) != 4 or not all(
                isinstance(x, str) for x in item):
            continue
        did, eco, name, text = item
        p = eco, name
        current = state.running.get(did, {}).get(p)
        target = lookup.get(p, {}).get(text)
        if current is None or target is None or target <= current or (did, p) in seen:
            continue
        charge = slot(did, p, target)
        if len(charges) >= slots and charge not in charges:
            continue
        seen.add((did, p))
        charges.add(charge)
        accepted.append((did, p, target))
        groups.setdefault(did, {})[p] = target
    if state.needs:
        for did, moves in groups.items():
            while moves:
                problem = broken({**state.running[did], **moves}, moves, state.needs)
                if problem is None:
                    break
                holder, _, dep, _, _ = problem
                del moves[holder if holder in moves else dep]
    for did, p, v in accepted:
        if p in groups[did]:
            state.add(did, {p: v})
    if state.slots:
        # Any later feasible extension would have fit at the earlier check
        # too. Include intervening moves on that deployment in its witness.
        for did, aid, pkg, _ in state.candidates(exposures):
            moves = state.fix(did, aid, pkg)
            if moves:
                state.add(did, moves)
                if not state.slots:
                    break
    return state.output
