"""Day-indexed historical reads. No request replays the event log."""
from bisect import bisect_right
from collections import OrderedDict
from typing import NamedTuple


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


class History:
    """One entry per changed deployment/day, sharing unchanged scan data.

    Opening days are copied only on the first membership change per day.
    Same-day writes replace the last entry so intermediate states disappear.
    """
    def __init__(self, deployments):
        self.floor = 0
        self.rows = {d: [Snapshot(0, dep["criticality"], dep["windows"], None, {}, {}, {})]
                     for d, dep in deployments.items()}
        self.pages = OrderedDict()
        self.summaries = OrderedDict()

    def snapshot(self, did, day):
        rows = self.rows[did]
        if day >= rows[-1].day:
            return rows[-1]
        return rows[bisect_right(rows, day, key=lambda row: row.day) - 1]

    def update(self, did, day, fleet, opened=(), closed=()):
        rows = self.rows[did]
        last = rows[-1]
        origins = last.opened
        if opened or closed:
            if day != last.day or (len(rows) > 1 and rows[-2].opened is origins):
                origins = origins.copy()
            for aid in closed:
                del origins[aid]
            for aid in opened:
                origins[aid] = day
            self.pages.pop((did, day), None)
        dep = fleet.deployments[did]
        row = Snapshot(day, dep["criticality"], dep["windows"], fleet.last_scans[did],
                       fleet.scan_text[did], fleet.via[did], origins)
        if last.day == day:
            rows[-1] = row
        else:
            rows.append(row)

    def ordered(self, did, snapshot, ecosystem, advisories):
        key = did, snapshot.day
        if key not in self.pages:
            index = {None: sorted(snapshot.opened)}
            for aid in index[None]:
                index.setdefault(advisories[aid]["ecosystem"], []).append(aid)
            if len(self.pages) >= 1200:
                self.pages.popitem(last=False)
            self.pages[key] = index
        return self.pages[key].get(ecosystem, ())
