"""Day-indexed historical reads. No request replays the event log."""
from bisect import bisect_left, bisect_right
from collections import OrderedDict, defaultdict
from typing import NamedTuple
from types import MappingProxyType
from .baseline_planner import contains


def roots(running, requirements):
    """Reachability depends on installed edges, even if a range is unsatisfied."""
    edges = {p: [q for q, _ in requirements.get(p, ()) if q in running] for p in running}
    children = {q for neighbors in edges.values() for q in neighbors}
    via = {p: [] for p in running}
    for top in sorted(running.keys() - children):
        todo, seen = [top], set()
        while todo:
            p = todo.pop()
            if p not in seen:
                seen.add(p)
                via[p].append(top[1])
                todo.extend(edges[p])
    return via


class Snapshot(NamedTuple):
    day: int
    criticality: int
    windows: list
    last_scan_day: object
    texts: dict
    via: dict
    opened: dict
    recorded_seq: int = 0


class Superseded(NamedTuple):
    superseded_seq: int
    recorded_day: int
    start: int
    rows: list


class History:
    """One entry per changed deployment/day, sharing unchanged scan data.

    Opening days are copied only on the first membership change per day.
    Same-day writes replace the last entry so intermediate states disappear.
    """
    def __init__(self, deployments):
        self.floor = 0
        self.import_day = 0
        self.first = []
        self.prior = defaultdict(list)
        self.revisions = defaultdict(list)
        self.events = []
        self.flags = {}
        self.severity_days = []
        self.flag_seqs = []
        self.rows = {d: [Snapshot(0, dep["criticality"], dep["windows"], None, {}, {}, {})]
                     for d, dep in deployments.items()}
        self.pages = OrderedDict()
        self.summaries = OrderedDict()
        self.weights = OrderedDict()
        self.shared_day = None
        self.shared = {}

    def boundary(self, known):
        i = bisect_right(self.first, known, key=lambda t: t[0])
        return self.first[i][1] if i < len(self.first) else None

    def snapshot(self, did, day, boundary=None):
        rows = self.rows[did]
        if boundary is not None and did in self.prior:
            # Only late scans can change an earlier day's membership. The
            # first replacement since the cut holds the old timeline prefix.
            prior = self.prior[did]
            i = bisect_left(prior, boundary, key=lambda x: x.superseded_seq)
            while i < len(prior):
                if prior[i].recorded_day > day + 14:
                    break
                if prior[i].start <= day:
                    rows = prior[i].rows
                    break
                i += 1
        if day >= rows[-1].day:
            return rows[-1]
        return rows[bisect_right(rows, day, key=lambda row: row.day) - 1]

    def update(self, did, day, fleet, opened=(), closed=()):
        rows = self.rows[did]
        last = rows[-1]
        origins = last.opened
        if opened or closed:
            if len(closed) == len(origins):
                # Fleet-wide rollouts often give many deployments exactly
                # the same set of new exposures. Share immutable day maps.
                if len(opened) < 16:
                    origins = dict.fromkeys(opened, day)
                else:
                    if self.shared_day != day:
                        self.shared.clear()
                        self.shared_day = day
                    members = frozenset(opened)
                    if members not in self.shared:
                        self.shared[members] = MappingProxyType(dict.fromkeys(members, day))
                    origins = self.shared[members]
            else:
                if (day != last.day or day < fleet.day or isinstance(origins, MappingProxyType) or self.weights
                        or (len(rows) > 1 and rows[-2].opened is origins)):
                    origins = origins.copy()
                for aid in closed:
                    del origins[aid]
                origins.update(dict.fromkeys(opened, day))
        dep = fleet.deployments[did]
        row = Snapshot(day, dep["criticality"], dep["windows"], fleet.last_scans[did],
                       fleet.scan_text[did], fleet.via[did], origins, fleet.seq)
        if last.day == day:
            rows[-1] = row
        else:
            rows.append(row)

    def revise(self, aid, adv, day, seq):
        """Revision times are monotone. An empty range list marks withdrawal."""
        ranges = adv["ranges"] if adv["withdrawn_day"] is None else ()
        prior = self.revisions[aid]
        if prior and prior[-1][2] != adv["severity"]:
            self.severity_days.append(day)
        prior.append(((day, seq), ranges, adv["severity"]))
        self.events.append(((day, seq), (adv["ecosystem"], adv["package"]), aid, ranges))

    def severity(self, aid, day):
        versions = self.revisions[aid]
        if versions[-1][0][0] <= day:
            return versions[-1][2]
        i = bisect_right(versions, day, key=lambda v: v[0][0])
        return versions[i - 1][2] if i else 0

    def affected_at(self, packages, at, by_package):
        for pkg, key in packages.items():
            for aid in by_package.get(pkg, ()):
                versions = self.revisions[aid]
                i = bisect_right(versions, at, key=lambda v: v[0])
                if i and contains(versions[i-1][1], key):
                    yield aid

    def correct(self, fleet, did, day, texts, packages):
        """Insert after the last moment of the scan day. Only this deployment
        and its at most fourteen subsequent days can change. Keep the old
        suffix for knowledge cuts. Later reports restore the versions but
        continuous exposures may carry a corrected opening date past them.
        """
        rows = self.rows[did]
        pos = bisect_right(rows, day, key=lambda row: row.day) - 1
        old = rows[pos:]
        self.prior[did].append(Superseded(fleet.seq, fleet.day, day, old))
        # A report can be late for the fleet but still be the next event
        # for this deployment. With no subsequent feed changes, the normal
        # version delta is valid at the scan moment. Keep the old view above
        # for earlier knowledge cuts, then let the caller apply that delta.
        if rows[-1].day <= day and (not self.events or self.events[-1][0][0] <= day):
            return False
        prefix = pos + int(old[0].day < day)
        # Settings don't arrive late. Preserve their end-of-day values, and
        # replay scan and feed moments in valid time, including same-day gaps.
        future = [(at, scan, None, None) for at, scan in fleet.observed[did]
                  if at[0] > day]
        relevant = set(packages)
        for _, (_, seen), _, _ in future:
            relevant.update(seen)
        i = bisect_right(self.events, day, key=lambda e: e[0][0])
        future.extend(e for e in self.events[i:] if e[1] in relevant)
        future.sort(key=lambda e: e[0])
        moments = defaultdict(list)
        for event in future:
            moments[event[0][0]].append(event)
        dates = {day, *moments, *(v.day for v in old[1:])}
        held = old[0].opened
        scanned = day
        replacement = []
        for date in sorted(dates):
            start = self.snapshot(did, date)
            if date == day:
                moments[date].append(((day, fleet.seq), (texts, packages), None, None))
            previous = held
            for at, item, aid, ranges in moments[date]:
                if aid is None:
                    texts, packages = item
                    scanned = date
                    edges = {p: fleet.needs.get((p, key), ()) for p, key in packages.items()}
                    via = roots(packages, edges)
                    held = {a: held.get(a, date)
                            for a in self.affected_at(packages, at, fleet.by_package)}
                elif item in packages:
                    if held is previous:
                        held = dict(held)
                    if contains(ranges, packages[item]):
                        held.setdefault(aid, date)
                    else:
                        held.pop(aid, None)
            if held == start.opened:
                held = start.opened
            replacement.append(Snapshot(date, start.criticality, start.windows, scanned,
                                        texts, via, held, fleet.seq))
        rows[prefix:] = replacement
        fleet.deployments[did]["packages"] = packages
        fleet.scan_text[did] = texts
        fleet.last_scans[did] = scanned
        fleet._graph(did)
        return True

    def ordered(self, did, snapshot, ecosystem, advisories):
        key = did, snapshot.day, snapshot.recorded_seq
        if key not in self.pages:
            index = {None: sorted(snapshot.opened)}
            for aid in index[None]:
                index.setdefault(advisories[aid]["ecosystem"], []).append(aid)
            if len(self.pages) >= 1200:
                self.pages.popitem(last=False)
            self.pages[key] = index
        return self.pages[key].get(ecosystem, ())

    def totals(self, opened, day, factors, epoch):
        """Cache a step function for each large, unchanged exposure set.

        A deadline multiplies the base by five. Exploitation multiplies it
        by ten. When both apply the two increments interact by 4 * 9.
        """
        key = id(opened), epoch
        if key not in self.weights:
            changes = {}
            base = 0
            for aid, start in opened.items():
                delay, active, weight = factors[aid]
                base += weight
                due = start + delay + 1
                late = changes.setdefault(due, [0, 0, 0])
                late[0] += 1
                late[2] += weight * 4
                if active is not None:
                    exploit = changes.setdefault(active, [0, 0, 0])
                    exploit[1] += 1
                    exploit[2] += weight * 9
                    changes[max(due, active)][2] += weight * 36
            points, values = [], [(0, 0, base)]
            for when, (dl, de, dr) in sorted(changes.items()):
                late, exploited, risk = values[-1]
                points.append(when)
                values.append((late + dl, exploited + de, risk + dr))
            if len(self.weights) >= 900:
                self.weights.popitem(last=False)
            # Keep a strong reference so identities cannot be recycled.
            self.weights[key] = opened, points, values
        _, points, values = self.weights[key]
        return values[bisect_right(points, day)]
