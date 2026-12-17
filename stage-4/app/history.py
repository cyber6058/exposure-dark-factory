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


class OpeningIndex(NamedTuple):
    """prefix[i] covers openings on the first i distinct start dates.

    Indexes are immutable so prior knowledge cuts can retain their masks.
    A close removes bits from every later prefix. New openings always
    belong to the last date, including during chronological correction.
    """
    dates: tuple = ()
    prefix: tuple = (0,)

    def change(self, day, added, removed=0):
        dates, prefix = self
        if removed:
            keep = ~removed
            starts, masks = [], [0]
            for start, mask in zip(dates, prefix[1:]):
                retained = mask & keep
                if retained != masks[-1]:
                    starts.append(start)
                    masks.append(retained)
            dates, prefix = tuple(starts), tuple(masks)
        if added:
            if dates and dates[-1] == day:
                prefix = prefix[:-1] + (prefix[-1] | added,)
            else:
                dates += (day,)
                prefix += (prefix[-1] | added,)
        return OpeningIndex(dates, prefix)

    def masks(self, day, deadlines):
        late = 0
        for delay, members in deadlines.items():
            late |= members & self.prefix[bisect_left(self.dates, day - delay)]
        return self.prefix[-1], late


class Snapshot(NamedTuple):
    day: int
    criticality: int
    windows: list
    last_scan_day: object
    texts: dict
    via: dict
    opened: dict
    recorded_seq: int = 0
    index: OpeningIndex = OpeningIndex()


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
        self.coverage_day = {}
        self.coverage = OrderedDict()
        self.flags = {}
        self.bits = {}
        self.rows = {d: [Snapshot(0, dep["criticality"], dep["windows"], None, {}, {}, {})]
                     for d, dep in deployments.items()}
        self.pages = OrderedDict()
        self.summaries = OrderedDict()
        self.shared = OrderedDict()

    def mask(self, members):
        # Each advisory appears at most once in a membership delta.
        return sum(map(self.bits.__getitem__, members))

    def newly_opened(self, members, day):
        """Share the map and its index across identical fleet transitions."""
        if len(members) < 16:
            return dict.fromkeys(members, day), OpeningIndex().change(day, self.mask(members))
        key = day, frozenset(members)
        if key not in self.shared:
            if len(self.shared) >= 512:
                self.shared.popitem(last=False)
            origins = MappingProxyType(dict.fromkeys(key[1], day))
            self.shared[key] = origins, OpeningIndex().change(day, self.mask(members))
        return self.shared[key]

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
        index = last.index
        if opened or closed:
            if len(closed) == len(origins):
                origins, index = self.newly_opened(opened, day)
            else:
                if (day != last.day or day < fleet.day or isinstance(origins, MappingProxyType)
                        or (len(rows) > 1 and rows[-2].opened is origins)):
                    origins = origins.copy()
                for aid in closed:
                    del origins[aid]
                origins.update(dict.fromkeys(opened, day))
                index = index.change(day, self.mask(opened), self.mask(closed))
        dep = fleet.deployments[did]
        row = Snapshot(day, dep["criticality"], dep["windows"], fleet.last_scans[did],
                       fleet.scan_text[did], fleet.via[did], origins, fleet.seq, index)
        if last.day == day:
            rows[-1] = row
        else:
            rows.append(row)

    def revise(self, aid, adv, day, seq):
        """Revision times are monotone. An empty range list marks withdrawal."""
        ranges = adv["ranges"] if adv["withdrawn_day"] is None else ()
        prior = self.revisions[aid]
        if not prior:
            self.bits[aid] = 1 << len(self.bits)
        # A severity-only edit changes deadlines and weights, never membership.
        if not prior or prior[-1][1] != ranges:
            pkg = adv["ecosystem"], adv["package"]
            self.events.append(((day, seq), pkg, aid, ranges))
            self.coverage_day[pkg] = day
        prior.append(((day, seq), ranges, adv["severity"]))

    def severity(self, aid, day):
        versions = self.revisions[aid]
        if versions[-1][0][0] <= day:
            return versions[-1][2]
        i = bisect_right(versions, day, key=lambda v: v[0][0])
        return versions[i - 1][2] if i else 0

    def affected_at(self, packages, at, by_package):
        """Equal installs between the same range changes have identical coverage."""
        epoch = bisect_right(self.events, at, key=lambda e: e[0])
        signature = epoch, frozenset(packages.items())
        if signature not in self.coverage:
            members = set()
            for pkg, key in packages.items():
                for aid in by_package.get(pkg, ()):
                    versions = self.revisions[aid]
                    i = bisect_right(versions, at, key=lambda v: v[0])
                    if i and contains(versions[i-1][1], key):
                        members.add(aid)
            if len(self.coverage) >= 1024:
                self.coverage.popitem(last=False)
            self.coverage[signature] = frozenset(members)
        return self.coverage[signature]

    def correct(self, fleet, did, day, texts, packages):
        """Insert after the last moment of the scan day. Only this deployment
        and its at most fourteen subsequent days can change. Keep the old
        suffix for knowledge cuts. Later reports restore the versions but
        continuous exposures may carry a corrected opening date past them.
        """
        rows = self.rows[did]
        pos = len(rows) - 1
        if rows[pos].day > day:
            pos = bisect_right(rows, day, key=lambda row: row.day) - 1
        old = rows[pos:]
        self.prior[did].append(Superseded(fleet.seq, fleet.day, day, old))
        # A report can be late for the fleet but still be the next event
        # for this deployment. With no subsequent feed changes, the normal
        # version delta is valid at the scan moment. Keep the old view above
        # for earlier knowledge cuts, then let the caller apply that delta.
        if rows[-1].day <= day:
            if not self.events or self.events[-1][0][0] <= day:
                return False
            # A later feed change to an unrelated package cannot affect
            # the version delta. Check packages removed by this scan too.
            installed = fleet.deployments[did]["packages"]
            if all(self.coverage_day.get(p, 0) <= day for p in installed.keys() | packages.keys()):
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
        index = old[0].index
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
                    members = self.affected_at(packages, at, fleet.by_package)
                    if members.isdisjoint(held):
                        held, index = self.newly_opened(members, date)
                    elif members != held.keys():
                        index = index.change(date, self.mask(members - held.keys()),
                                             self.mask(held.keys() - members))
                        held = {a: held.get(a, date) for a in members}
                elif item in packages:
                    covered = contains(ranges, packages[item])
                    if covered == (aid in held):
                        continue
                    if held is previous or isinstance(held, MappingProxyType):
                        held = dict(held)
                    if covered:
                        held.setdefault(aid, date)
                        index = index.change(date, self.bits[aid])
                    else:
                        held.pop(aid, None)
                        index = index.change(date, 0, self.bits[aid])
            if held == start.opened:
                held = start.opened
                index = start.index
            replacement.append(Snapshot(date, start.criticality, start.windows, scanned,
                                        texts, via, held, fleet.seq, index))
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
