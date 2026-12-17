"""Fleet projection. All public operations run under the journal's writer lock."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from functools import lru_cache

from . import planner
from .baseline_planner import contains, last_fix, guard
from .validation import Fault, check, parse_version


@lru_cache(maxsize=8192)
def render(version):
    return ".".join(map(str, version))


def grace(severity):
    return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180


def conflict(code):
    raise Fault(409, code)


def missing():
    raise Fault(404, "not_found")


class Fleet:
    def __init__(self, initial):
        self.day = 0
        self.credentials = {(role, None): initial[role + "_token"]
                            for role in ("feed", "scanner", "ops")}
        self.credentials.update({("team", x["team_id"]): x["token"] for x in initial["teams"]})
        self.callers = {v: k for k, v in self.credentials.items()}
        self.used = set(self.callers)
        self.deployments = {x["deployment_id"]: dict(criticality=x["criticality"],
                            windows=x["windows"], packages={}) for x in initial["deployments"]}
        self.owners = {x["deployment_id"]: x["team_id"] for x in initial["deployments"]}
        self.sorted_ids = sorted(self.owners)
        self.last_scans = dict.fromkeys(self.owners)
        self.releases = defaultdict(list)
        self.advisories = {}
        self.by_package = defaultdict(list)
        self.affected = defaultdict(dict)
        self.fixable = {}
        self.package_fixes = defaultdict(dict)
        self.open = {did: {} for did in self.owners}
        self.planned = set()
        self._summary = None

    def require_deployment(self, did, team):
        if did not in self.owners or (team is not None and self.owners[did] != team):
            missing()

    def deployment(self, did):
        dep = self.deployments[did]
        items = [{"package": p, "version": render(v)} for p, v in sorted(dep["packages"].items())]
        return {"deployment": dict(dep, deployment_id=did, team_id=self.owners[did],
                                   last_scan_day=self.last_scans[did], packages=items)}

    def advisory(self, aid):
        adv = self.advisories[aid]
        ranges = [{"introduced": render(lo) if lo else None, "fixed": render(hi) if hi else None}
                  for lo, hi in adv["ranges"]]
        return {"advisory": dict(adv, advisory_id=aid, ranges=ranges)}

    def exposures(self, team, did_filter, limit, cursor):
        result = []
        for did in ([did_filter] if did_filter else self.sorted_ids):
            if did < cursor[0] or (team is not None and self.owners[did] != team):
                continue
            opened = self.open[did]
            for aid in sorted(opened):
                if (did, aid) <= cursor:
                    continue
                if len(result) == limit:
                    return {"exposures": result, "has_more": True}
                adv, exp = self.advisories[aid], opened[aid]
                pkg = adv["package"]
                result.append(dict(exp, package=pkg,
                                   version=render(self.deployments[did]["packages"][pkg]),
                                   exploited=adv["exploited_day"] is not None,
                                   overdue=self.day > exp["fix_by"]))
        return {"exposures": result, "has_more": False}

    def summary(self):
        if self._summary is None:
            count = overdue = exploited = risk = 0
            for did, opened in self.open.items():
                count += len(opened)
                criticality = self.deployments[did]["criticality"]
                for aid, exp in opened.items():
                    adv = self.advisories[aid]
                    late = self.day > exp["fix_by"]
                    active = adv["exploited_day"] is not None
                    overdue += late
                    exploited += active
                    risk += criticality * adv["severity"] * (10 if active else 1) * (5 if late else 1)
            self._summary = dict(day=self.day, open_exposures=count, overdue=overdue,
                                 exploited_open=exploited, risk=risk)
        return self._summary

    def _open(self, did, aid, day):
        deadline = day + grace(self.advisories[aid]["severity"])
        self.open[did][aid] = dict(deployment_id=did, advisory_id=aid, opened_day=day,
                                   fix_by=deadline)

    def _affected(self, pkg, version):
        if version is None or pkg not in self.by_package:
            return frozenset()
        cache = self.affected[pkg]
        if version not in cache:
            cache[version] = frozenset(aid for aid in self.by_package[pkg]
                                       if contains(self.advisories[aid]["ranges"], version))
        return cache[version]

    def _scan(self, did, body):
        new = {x["package"]: parse_version(x["version"]) for x in body["packages"]}
        previous = self.deployments[did]["packages"]
        changed = [p for p in new.keys() | previous.keys() if new.get(p) != previous.get(p)]
        for pkg in changed:
            if pkg in new:
                versions = self.releases.get(pkg, ())
                index = bisect_left(versions, new[pkg])
                if index == len(versions) or versions[index] != new[pkg]:
                    conflict("unknown_release")
        for pkg in changed:
            before = self._affected(pkg, previous.get(pkg))
            after = self._affected(pkg, new.get(pkg))
            for aid in before - after:
                del self.open[did][aid]
            for aid in after - before:
                self._open(did, aid, body["day"])
        self.deployments[did]["packages"] = new
        self.last_scans[did] = body["day"]

    def _publish(self, body):
        aid, pkg = body["advisory_id"], body["package"]
        if aid in self.advisories:
            conflict("already_exists")
        ranges = [(parse_version(i["introduced"]) if i["introduced"] else None,
                   parse_version(i["fixed"]) if i["fixed"] else None) for i in body["ranges"]]
        self.advisories[aid] = dict(package=pkg, ranges=ranges, severity=body["severity"],
                                    likelihood=body["likelihood"], published_day=body["day"],
                                    exploited_day=None)
        self.by_package[pkg].append(aid)
        self.affected.pop(pkg, None)
        self.fixable.pop(pkg, None)
        self.package_fixes.pop(pkg, None)
        for did, dep in self.deployments.items():
            if pkg in dep["packages"] and contains(ranges, dep["packages"][pkg]):
                self._open(did, aid, body["day"])

    def _rotate(self, body):
        caller = body.get("role", "team"), body.get("team_id")
        if caller not in self.credentials:
            missing()
        token = body["token"]
        if token in self.used:
            conflict("token_taken")
        del self.callers[self.credentials[caller]]
        self.credentials[caller] = token
        self.callers[token] = caller
        self.used.add(token)
        return {"token": {k: v for k, v in body.items() if k != "token"}}

    def _has_fix(self, pkg, current):
        """A released target can close any one of the currently matching advisories."""
        answers = self.package_fixes[pkg]
        if current not in answers:
            versions = self.releases[pkg]
            answers[current] = False
            if versions[-1] > current and pkg in self.by_package:
                if pkg not in self.fixable:
                    self.fixable[pkg] = {
                        aid: target for aid in self.by_package[pkg]
                        if (target := last_fix(versions, self.advisories[aid]["ranges"])) is not None
                    }
                fixes = self.fixable[pkg]
                if fixes:
                    answers[current] = any(fixes[aid] > current
                                           for aid in self._affected(pkg, current) & fixes.keys())
        return answers[current]

    def _verify_upgrades(self, day, slots, recorded):
        """Check a recorded decision against the fleet at that point in the journal."""
        upgrades = recorded["plan"]["upgrades"]
        check(type(upgrades) is list and len(upgrades) <= slots)
        used = set()
        for item in upgrades:
            check(type(item) is dict and len(item) == 3)
            did, pkg = item["deployment_id"], item["package"]
            dep = self.deployments[did]
            check(day % 7 in dep["windows"] and (did, pkg) not in used)
            target = parse_version(item["version"])
            check(target > dep["packages"][pkg])
            versions = self.releases[pkg]
            index = bisect_left(versions, target)
            check(index < len(versions) and versions[index] == target)
            used.add((did, pkg))
        if len(used) < slots:
            for did, dep in self.deployments.items():
                if day % 7 in dep["windows"] and self.open[did]:
                    for pkg, current in dep["packages"].items():
                        check((did, pkg) in used or not self._has_fix(pkg, current))
        return upgrades

    def _upgrades(self, day, slots):
        if not slots or not any(
                self.releases[pkg][-1] > current
                for dep in self.deployments.values() if day % 7 in dep["windows"]
                for pkg, current in dep["packages"].items()):
            return []
        # Keep planner input order stable across Python hash seeds.
        exposures = [self.open[did][aid] for did in self.sorted_ids
                     for aid in sorted(self.open[did])]
        args = day, slots, self.deployments, self.releases, self.advisories, exposures
        return [dict(deployment_id=did, package=pkg, version=render(version))
                for did, pkg, version in guard(planner.plan(*args), *args)]

    def apply(self, action, target, body, replay=False, recorded_plan=None):
        """Check the state before modifying it. Replay skips the planner and response assembly."""
        day = body["day"]
        if day < self.day:
            conflict("stale_time")
        status, result = 200, None
        if action == "tokens":
            result = self._rotate(body)
        elif action == "releases":
            versions = self.releases[body["package"]]
            version = parse_version(body["version"])
            index = bisect_right(versions, version)
            if index and versions[index - 1] == version:
                conflict("already_released")
            versions.insert(index, version)
            self.fixable.pop(body["package"], None)
            self.package_fixes.pop(body["package"], None)
            status, result = 201, {"release": body}
        elif action == "advisories":
            self._publish(body)
            status, result = 201, self.advisory(body["advisory_id"])
        elif action == "exploited":
            adv = self.advisories[target]
            if adv["exploited_day"] is not None:
                conflict("already_exploited")
            adv["exploited_day"] = day
            result = self.advisory(target)
        elif action in ("scans", "changes"):
            if action == "scans":
                self._scan(target, body)
            else:
                self.deployments[target].update({k: v for k, v in body.items() if k != "day"})
            if not replay:
                result = self.deployment(target)
        elif action == "plans":
            if day in self.planned:
                conflict("already_planned")
            if not replay:
                slots = body["slots"]
                upgrades = (self._upgrades(day, slots) if recorded_plan is None else
                            self._verify_upgrades(day, slots, recorded_plan))
                status, result = 201, {"plan": dict(body, upgrades=upgrades)}
            self.planned.add(day)
        else:
            raise Fault()
        if self.day != day or action in ("scans", "changes", "exploited", "advisories"):
            self._summary = None
        self.day = day
        return status, result
