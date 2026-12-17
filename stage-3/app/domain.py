"""Fleet projection. All public operations run under the journal's writer lock."""
from bisect import bisect_right, insort
from collections import defaultdict

from . import planner
from .baseline_planner import contains, last_fix, guard, eligible
from .validation import Fault, check
from .versions import parse


def identity(item):
    return item.get("ecosystem", "plain"), item["package"]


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
                            windows=x["windows"], packages={}, freezes=[], frozen=False) for x in initial["deployments"]}
        self.owners = {x["deployment_id"]: x["team_id"] for x in initial["deployments"]}
        self.sorted_ids = sorted(self.owners)
        self.last_scans = dict.fromkeys(self.owners)
        self.scan_text = {did: {} for did in self.owners}
        self.range_text = {}
        # Scans may name withdrawn releases. Only active targets go to the planner.
        self.catalog = defaultdict(dict)
        # Deployment positions and release ordinals never change within a journal.
        self.dep_number = {did: i for i, did in enumerate(self.sorted_ids)}
        self.release_rows = []
        self.release_number = {}
        self.yanked = set()
        self.releases = defaultdict(list)
        self.advisories = {}
        self.by_package = defaultdict(list)
        self.affected = defaultdict(dict)
        self.fixable = {}
        self.package_fixes = defaultdict(dict)
        self.open = {did: {} for did in self.owners}
        self.pages = {}
        self.planned = set()
        self._summary = None

    def require_deployment(self, did, team):
        if did not in self.owners or (team is not None and self.owners[did] != team):
            missing()

    def deployment(self, did, package_ref=None):
        dep = self.deployments[did]
        items = package_ref
        if items is None:
            items = [dict(ecosystem=e, package=p, version=v)
                     for (e, p), v in sorted(self.scan_text[did].items())]
        return {"deployment": dict(criticality=dep["criticality"], windows=dep["windows"],
                                   deployment_id=did, team_id=self.owners[did],
                                   last_scan_day=self.last_scans[did], packages=items)}

    def advisory(self, aid):
        return {"advisory": dict(self.advisories[aid], advisory_id=aid, ranges=self.range_text[aid])}

    def _ordered(self, did, ecosystem=None):
        """Index membership only. Version, overdue and exploit status stay live."""
        if did not in self.pages:
            opened = self.open[did]
            index = {None: sorted(opened)}
            for aid in index[None]:
                index.setdefault(opened[aid]["ecosystem"], []).append(aid)
            self.pages[did] = index
        return self.pages[did].get(ecosystem, ())

    def exposures(self, team, did_filter, limit, cursor, ecosystem=None):
        result = []
        for did in ([did_filter] if did_filter else self.sorted_ids):
            if did < cursor[0] or (team is not None and self.owners[did] != team):
                continue
            opened = self.open[did]
            ordered = self._ordered(did, ecosystem)
            start = bisect_right(ordered, cursor[1]) if did == cursor[0] else 0
            for aid in ordered[start:]:
                if len(result) == limit:
                    return {"exposures": result, "has_more": True}
                adv, exp = self.advisories[aid], opened[aid]
                result.append(dict(exp, version=self.scan_text[did][identity(adv)],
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
        self.pages.pop(did, None)
        deadline = day + grace(self.advisories[aid]["severity"])
        self.open[did][aid] = dict(deployment_id=did, advisory_id=aid, opened_day=day,
                                   ecosystem=self.advisories[aid]["ecosystem"],
                                   package=self.advisories[aid]["package"], fix_by=deadline)

    def _affected(self, pkg, version):
        if version is None or pkg not in self.by_package:
            return frozenset()
        cache = self.affected[pkg]
        if version not in cache:
            cache[version] = frozenset(aid for aid in self.by_package[pkg]
                                       if contains(self.advisories[aid]["ranges"], version))
        return cache[version]

    def _scan(self, did, body, scan):
        if scan is None:
            texts = {identity(x): x["version"] for x in body["packages"]}
            new = {pkg: parse(pkg[0], text) for pkg, text in texts.items()}
        else:
            texts, new = scan.texts, scan.versions
        previous = self.deployments[did]["packages"]
        changed = [] if new == previous else [
            p for p in new.keys() | previous.keys() if new.get(p) != previous.get(p)]
        for pkg in changed:
            if pkg in new and new[pkg] not in self.catalog.get(pkg, {}):
                conflict("unknown_release")
        for pkg in changed:
            before = self._affected(pkg, previous.get(pkg))
            after = self._affected(pkg, new.get(pkg))
            for aid in before - after:
                self.pages.pop(did, None)
                del self.open[did][aid]
            for aid in after - before:
                self._open(did, aid, body["day"])
        self.deployments[did]["packages"] = new
        self.scan_text[did] = texts
        self.last_scans[did] = body["day"]

    def _publish(self, body):
        aid, pkg = body["advisory_id"], identity(body)
        eco, name = pkg
        if aid in self.advisories:
            conflict("already_exists")
        self.range_text[aid] = body["ranges"]
        ranges = [(parse(eco, i["introduced"]) if i["introduced"] else None,
                   parse(eco, i["fixed"]) if i["fixed"] else None) for i in body["ranges"]]
        self.advisories[aid] = dict(ecosystem=eco, package=name, ranges=ranges, severity=body["severity"],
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
            rows = self.releases[pkg]
            answers[current] = False
            if rows and rows[-1][0] > current and pkg in self.by_package:
                if pkg not in self.fixable:
                    versions = [key for key, _ in rows]
                    self.fixable[pkg] = {
                        aid: target for aid in self.by_package[pkg]
                        if (target := last_fix(versions, self.advisories[aid]["ranges"])) is not None
                    }
                fixes = self.fixable[pkg]
                if fixes:
                    answers[current] = any(fixes[aid] > current
                                           for aid in self._affected(pkg, current) & fixes.keys())
        return answers[current]

    def _pack(self, did, pkg, text):
        return self.release_number[pkg, text] * len(self.sorted_ids) + self.dep_number[did]

    def expand_plan(self, plan):
        """Resolve compact retry records, independent of subsequent yanks and scans."""
        rows = []
        for ref in plan["upgrades"]:
            release, dep = divmod(ref, len(self.sorted_ids))
            (eco, pkg), _, text = self.release_rows[release]
            rows.append(dict(deployment_id=self.sorted_ids[dep], ecosystem=eco,
                             package=pkg, version=text))
        return dict(plan, upgrades=rows)

    def _verify_upgrades(self, day, slots, recorded, legacy):
        """Validate references at the historical instant before accepting the plan."""
        upgrades = recorded["plan"]["upgrades"]
        check(type(upgrades) is list)
        count = len(self.sorted_ids)
        allowed = [self.deployments[did]["packages"] if eligible(self.deployments[did], day)
                   else {} for did in self.sorted_ids]
        used = [set() for _ in self.sorted_ids]
        paid = set()
        for item in upgrades:
            if legacy:
                check(type(item) is dict and len(item) == 3)
                ref = self._pack(item["deployment_id"], ("plain", item["package"]), item["version"])
            else:
                ref = item
            check(type(ref) is int and ref >= 0 and count)
            release, dep = divmod(ref, count)
            pkg, target, _ = self.release_rows[release]
            check(release not in self.yanked and target > allowed[dep][pkg] and pkg not in used[dep])
            used[dep].add(pkg)
            # Nonnegative release ordinals pay once per shared target. Plain
            # upgrades occupy their own disjoint namespace of negative IDs.
            paid.add(release if pkg[0] != "plain" else -1 - ref)
        check(len(paid) <= slots)
        if len(paid) < slots:
            for i, packages in enumerate(allowed):
                if self.open[self.sorted_ids[i]]:
                    for pkg, current in packages.items():
                        check(pkg in used[i] or not self._has_fix(pkg, current))
        return upgrades

    def _upgrades(self, day, slots):
        if not slots or not any(
                self.releases[pkg] and self.releases[pkg][-1][0] > current
                for dep in self.deployments.values() if eligible(dep, day)
                for pkg, current in dep["packages"].items()):
            return []
        exposures = [self.open[did][aid] for did in self.sorted_ids
                     for aid in self._ordered(did)]
        args = day, slots, self.deployments, self.releases, self.advisories, exposures
        return [self._pack(did, (eco, pkg), text)
                for did, eco, pkg, text in guard(planner.plan(*args), *args)]

    def _release(self, body, yank):
        pkg = identity(body)
        key = parse(pkg[0], body["version"])
        if yank:
            if key not in self.catalog.get(pkg, {}):
                conflict("unknown_release")
            text = self.catalog[pkg][key]
            number = self.release_number[pkg, text]
            if number in self.yanked:
                conflict("already_yanked")
            self.releases[pkg].remove((key, text))
            self.yanked.add(number)
        else:
            if key in self.catalog[pkg]:
                conflict("already_released")
            text = body["version"]
            self.release_number[pkg, text] = len(self.release_rows)
            self.release_rows.append((pkg, key, text))
            self.catalog[pkg][key] = text
            insort(self.releases[pkg], (key, text))
        self.fixable.pop(pkg, None)
        self.package_fixes.pop(pkg, None)
        return dict(body, ecosystem=pkg[0], version=text)

    def apply(self, action, target, body, replay=False, recorded_plan=None, team=None,
              legacy=False, scan=None):
        """Check the state before modifying it. Replay skips the planner and response assembly."""
        day = body["day"]
        if day < self.day:
            conflict("stale_time")
        status, result = 200, None
        if action == "tokens":
            result = self._rotate(body)
        elif action == "releases":
            status, result = 201, {"release": self._release(body, False)}
        elif action == "yanks":
            result = {"yank": self._release(body, True)}
        elif action == "freezes":
            did = body["deployment_id"]
            self.require_deployment(did, team)
            self.deployments[did]["freezes"].append((body["from"], body["until"]))
            status, result = 201, {"freeze": body}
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
                self._scan(target, body, scan)
            else:
                self.deployments[target].update({k: v for k, v in body.items() if k != "day"})
            if not replay:
                result = self.deployment(target, scan.index if scan else None)
        elif action == "plans":
            if day in self.planned:
                conflict("already_planned")
            if not replay:
                for dep in self.deployments.values():
                    dep["frozen"] = any(lo <= day <= hi for lo, hi in dep["freezes"])
                slots = body["slots"]
                upgrades = (self._upgrades(day, slots) if recorded_plan is None else
                            self._verify_upgrades(day, slots, recorded_plan, legacy))
                status, result = 201, {"plan": dict(body, upgrades=upgrades)}
            self.planned.add(day)
        else:
            raise Fault()
        if self.day != day or action in ("scans", "changes", "exploited", "advisories"):
            self._summary = None
        self.day = day
        return status, result
