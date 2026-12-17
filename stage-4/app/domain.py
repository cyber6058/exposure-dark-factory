"""Fleet projection. All public operations run under the journal's writer lock."""
from bisect import bisect_right, insort
from collections import defaultdict

from . import planner
from .baseline_planner import contains, last_fix, guard, eligible
from .validation import Fault, check, bounds
from .history import History, roots
from .rules import broken, closing_set, search_budget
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
        self.deployments = {x["deployment_id"]: dict(team_id=x["team_id"], criticality=x["criticality"],
                            windows=x["windows"], packages={}, requirements={}, freezes=[], frozen=False) for x in initial["deployments"]}
        self.owners = {x["deployment_id"]: x["team_id"] for x in initial["deployments"]}
        self.sorted_ids = sorted(self.owners)
        self.last_scans = dict.fromkeys(self.owners)
        self.latest_ref = dict.fromkeys(self.owners)
        self.scan_text = {did: {} for did in self.owners}
        self.history = History(self.deployments)
        self.via = {did: {} for did in self.owners}
        self.needs = {}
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
        self.deltas = defaultdict(dict)
        self.fixable = {}
        self.package_fixes = defaultdict(dict)
        self.complete = set()
        self.plan_rows = {}
        self.planned = set()
        self.recent = {}
        self.observed = defaultdict(list)
        self.acceptances = defaultdict(dict)
        self.seq = 0

    def require_deployment(self, did, team):
        if did not in self.owners or (team is not None and self.owners[did] != team):
            missing()

    def deployment(self, did, package_ref=None, day=None):
        view = self.history.snapshot(did, self.day if day is None else day)
        items = package_ref
        if items is None:
            items = [dict(ecosystem=e, package=p, version=v)
                     for (e, p), v in sorted(view.texts.items())]
        return {"deployment": dict(criticality=view.criticality, windows=view.windows,
                                   deployment_id=did, team_id=self.owners[did],
                                   last_scan_day=view.last_scan_day, packages=items)}

    def advisory(self, aid):
        return {"advisory": dict(self.advisories[aid], advisory_id=aid, ranges=self.range_text[aid])}

    def _planner_row(self, did, aid, start):
        adv = self.advisories[aid]
        pkg = identity(adv)
        return dict(deployment_id=did, advisory_id=aid, opened_day=start,
                    ecosystem=pkg[0], package=pkg[1], via=self.via[did][pkg],
                    fix_by=start + grace(adv["severity"]), accepted_until=None)

    def _planner_rows(self, did):
        """Rebuild missing rows lazily after a graph change or journal replay."""
        if did not in self.plan_rows:
            view = self.history.rows[did][-1]
            self.plan_rows[did] = [self._planner_row(did, aid, view.opened[aid])
                                   for aid in sorted(view.opened)]
        return self.plan_rows[did]

    def accepted_until(self, did, aid, day):
        periods = self.acceptances.get(did, {}).get(aid)
        if periods:
            pos = bisect_right(periods, day, key=lambda t: t[0])
            if pos and periods[pos-1][1] >= day:
                return periods[pos-1][1]
        return None

    def _flag(self, aid, boundary):
        seq = self.history.flags.get(aid)
        if seq is not None and (boundary is None or seq < boundary):
            return self.advisories[aid]["exploited_day"]
        return None

    def exposures(self, team, did_filter, limit, cursor, ecosystem=None, day=None, boundary=None):
        if day is None:
            day = self.day
        result = []
        for did in ([did_filter] if did_filter else self.sorted_ids):
            if did < cursor[0] or (team is not None and self.owners[did] != team):
                continue
            view = self.history.snapshot(did, day, boundary)
            ordered = self.history.ordered(did, view, ecosystem, self.advisories)
            start = bisect_right(ordered, cursor[1]) if did == cursor[0] else 0
            for aid in ordered[start:]:
                if len(result) == limit:
                    return {"exposures": result, "has_more": True}
                adv = self.advisories[aid]
                pkg = identity(adv)
                opened = view.opened[aid]
                due = opened + grace(self.history.severity(aid, day))
                active = self._flag(aid, boundary)
                until = self.accepted_until(did, aid, day)
                result.append(dict(deployment_id=did, advisory_id=aid, ecosystem=pkg[0],
                                   package=pkg[1], version=view.texts[pkg], via=view.via[pkg],
                                   opened_day=opened, fix_by=due, accepted_until=until,
                                   overdue=day > due and until is None,
                                   exploited=active is not None and active <= day))
        return {"exposures": result, "has_more": False}

    def summary(self, day=None, boundary=None):
        if day is None:
            day = self.day
        summaries = self.history.summaries
        cache_key = day, boundary
        if cache_key not in summaries:
            count = overdue = exploited = risk = 0
            # Group equal severities before computing deadlines and weights.
            groups = defaultdict(int)
            active = 0
            for aid, bit in self.history.bits.items():
                groups[self.history.severity(aid, day)] |= bit
                flag = self._flag(aid, boundary)
                if flag is not None and flag <= day:
                    active |= bit
            deadlines = defaultdict(int)
            for severity, mask in groups.items():
                deadlines[grace(severity)] |= mask
            weights = groups.items()
            if len(groups) > 7:
                # Severity is 0..100. Its seven binary digits cap the number
                # of weighted counts per deployment even for a diverse feed.
                planes = [0] * 7
                for severity, mask in groups.items():
                    for i in range(severity.bit_length()):
                        if severity & (1 << i):
                            planes[i] |= mask
                weights = [(1 << i, mask) for i, mask in enumerate(planes) if mask]
            for did in self.sorted_ids:
                view = self.history.snapshot(did, day, boundary)
                if not view.opened:
                    continue
                exposed, late = view.index.masks(day, deadlines)
                count += len(view.opened)
                exploited += (exposed & active).bit_count()
                for aid in self.acceptances.get(did, ()):
                    if aid in view.opened and self.accepted_until(did, aid, day) is not None:
                        exposed &= ~self.history.bits[aid]
                late &= exposed
                overdue += late.bit_count()
                # Multipliers 5 and 10 contribute increments of 4 and 9,
                # plus 36 when both apply. Accepted exposures weigh zero.
                score = 0
                for weight, mask in weights:
                    base = mask & exposed
                    due = mask & late
                    score += weight * (base.bit_count() + 4 * due.bit_count()
                                       + 9 * (base & active).bit_count()
                                       + 36 * (due & active).bit_count())
                risk += view.criticality * score
            if len(summaries) >= 512:
                summaries.popitem(last=False)
            summaries[cache_key] = dict(day=day, open_exposures=count, overdue=overdue,
                                  exploited_open=exploited, risk=risk)
        return summaries[cache_key]

    def _affected(self, pkg, version):
        if version is None or pkg not in self.by_package:
            return frozenset()
        cache = self.affected[pkg]
        if version not in cache:
            cache[version] = frozenset(aid for aid in self.by_package[pkg]
                                       if self.advisories[aid]["withdrawn_day"] is None
                                       and contains(self.advisories[aid]["ranges"], version))
        return cache[version]

    def _delta(self, pkg, old, new):
        """Version transitions share advisory deltas until the next publication."""
        cache = self.deltas[pkg]
        pair = old, new
        if pair not in cache:
            before = self._affected(pkg, old)
            after = self._affected(pkg, new)
            if len(cache) >= 256:
                cache.clear()
            cache[pair] = after - before, before - after
        return cache[pair]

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
        if body["day"] < self.day and self.history.correct(self, did, body["day"], texts, new):
            return texts, new
        if len(changed) == 1:
            p = changed[0]
            opened, closed = self._delta(p, previous.get(p), new.get(p))
        else:
            opened, closed = [], []
            for p in changed:
                added, removed = self._delta(p, previous.get(p), new.get(p))
                opened.extend(added)
                closed.extend(removed)
        self.deployments[did]["packages"] = new
        if changed:
            self._graph(did)
        self.scan_text[did] = texts
        self.last_scans[did] = body["day"]
        self.history.update(did, body["day"], self, opened, closed)
        return texts, new

    def _graph(self, did):
        dep = self.deployments[did]
        running = dep["packages"]
        dep["requirements"] = {p: self.needs[p, key] for p, key in running.items()
                               if (p, key) in self.needs}
        self.via[did] = roots(running, dep["requirements"])
        self.plan_rows.pop(did, None)

    def _publish(self, body, replay):
        aid, pkg = body["advisory_id"], identity(body)
        eco, name = pkg
        if aid in self.advisories:
            conflict("already_exists")
        self.range_text[aid] = body["ranges"]
        ranges = [(parse(eco, i["introduced"]) if i["introduced"] else None,
                   parse(eco, i["fixed"]) if i["fixed"] else None) for i in body["ranges"]]
        self.advisories[aid] = dict(ecosystem=eco, package=name, ranges=ranges, severity=body["severity"],
                                    likelihood=body["likelihood"], published_day=body["day"],
                                    exploited_day=None, amended_day=None, withdrawn_day=None)
        self.history.revise(aid, self.advisories[aid], body["day"], self.seq)
        self.by_package[pkg].append(aid)
        self.affected.pop(pkg, None)
        self.deltas.pop(pkg, None)
        self.complete.clear()
        self.fixable.pop(pkg, None)
        self.package_fixes.pop(pkg, None)
        for did, dep in self.deployments.items():
            if pkg in dep["packages"] and contains(ranges, dep["packages"][pkg]):
                self.history.update(did, body["day"], self, [aid])
                # An advisory opens just one row and leaves the graph intact.
                # Keep a complete cache sorted without rebuilding unrelated rows.
                if replay:
                    self.plan_rows.pop(did, None)
                elif did in self.plan_rows or len(self.history.rows[did][-1].opened) == 1:
                    rows = self.plan_rows.setdefault(did, [])
                    row = self._planner_row(did, aid, body["day"])
                    insort(rows, row, key=lambda r: r["advisory_id"])

    def _revise(self, aid, body, withdraw):
        adv = self.advisories[aid]
        pkg, day = identity(adv), body["day"]
        if withdraw:
            adv["withdrawn_day"] = day
        else:
            adv["amended_day"] = day
            adv["severity"] = body.get("severity", adv["severity"])
            if "ranges" in body:
                self.range_text[aid] = body["ranges"]
                adv["ranges"] = [bounds(pkg[0], r) for r in body["ranges"]]
        self.history.revise(aid, adv, day, self.seq)
        self.affected.pop(pkg, None)
        self.deltas.pop(pkg, None)
        self.complete.clear()
        self.fixable.pop(pkg, None)
        self.package_fixes.pop(pkg, None)
        for did, dep in self.deployments.items():
            if pkg not in dep["packages"]:
                continue
            before = aid in self.history.rows[did][-1].opened
            after = not withdraw and contains(adv["ranges"], dep["packages"][pkg])
            if before or after:
                self.plan_rows.pop(did, None)
            if before != after:
                self.history.update(did, day, self, [aid] if after else (), [aid] if before else ())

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
                    versions = [key for key, _, _ in rows]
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
        used = [{} for _ in self.sorted_ids]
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
            used[dep][pkg] = target
            # Nonnegative release ordinals pay once per shared target. Plain
            # upgrades occupy their own disjoint namespace of negative IDs.
            paid.add(release if pkg[0] != "plain" else -1 - ref)
        check(len(paid) <= slots)
        remaining = slots - len(paid)
        if self.needs:
            shared = {self.release_rows[n][:2] for n in paid if n >= 0}
            for packages, moves in zip(allowed, used):
                if moves:
                    check(not broken(packages | moves, moves, self.needs))
        if remaining:
            # Extension feasibility depends on the installed set, the moves
            # already made here, the unused capacity and the shared targets.
            # Reuse exact proofs until a release, yank or advisory changes
            # the search space. Eligibility and rule 3 were checked above.
            shared_key = frozenset(shared) if self.needs else frozenset()
            for i, packages in enumerate(allowed):
                if not packages or not self.history.rows[self.sorted_ids[i]][-1].opened:
                    continue
                did = self.sorted_ids[i]
                accepted = frozenset(a for a in self.acceptances.get(did, ())
                                     if self.accepted_until(did, a, day) is not None)
                proof = (frozenset(packages.items()), frozenset(used[i].items()),
                         remaining, shared_key, accepted)
                if proof in self.complete:
                    continue
                for pkg, current in packages.items():
                    if pkg in used[i] or not self._has_fix(pkg, current):
                        continue
                    exposed = self._affected(pkg, current) - accepted
                    if accepted and not any(self.fixable[pkg].get(a, current) > current for a in exposed):
                        continue
                    check(self.needs)
                    targets = (key for key, _, _ in self.releases[pkg] if key > current
                               and exposed - self._affected(pkg, key))
                    check(not closing_set(packages | used[i], used[i], self.needs,
                                          self.releases, pkg, targets, remaining, shared))
                if len(self.complete) >= 1200:
                    self.complete.clear()
                self.complete.add(proof)
        return upgrades

    def _outcomes(self, day):
        """Only scans later in valid time can confirm a move, even if delivered late."""
        results = []
        for when, (seq, refs) in self.recent.items():
            if when < day - 14:
                continue
            for ref in refs:
                index, dep = divmod(ref, len(self.sorted_ids))
                pkg, key, text = self.release_rows[index]
                did = self.sorted_ids[dep]
                confirmed = any(at > (when, seq) and pkg in seen and seen[pkg] >= key
                                for at, (_, seen) in self.observed[did])
                results.append(dict(day=when, deployment_id=did, team_id=self.owners[did],
                                    ecosystem=pkg[0], package=pkg[1], version=text,
                                    confirmed=confirmed))
        return results

    def _upgrades(self, day, slots):
        if not slots or not any(
                self.releases[pkg] and self.releases[pkg][-1][0] > current
                for dep in self.deployments.values() if eligible(dep, day)
                for pkg, current in dep["packages"].items()):
            return []
        exposures = []
        for did in self.sorted_ids:
            rows = self._planner_rows(did)
            if did not in self.acceptances:
                exposures.extend(rows)
            else:
                for row in rows:
                    until = self.accepted_until(did, row["advisory_id"], day)
                    exposures.append(row if until is None else dict(row, accepted_until=until))
        active = {aid: a for aid, a in self.advisories.items() if a.get("withdrawn_day") is None}
        args = day, slots, self.deployments, self.releases, active, exposures
        with search_budget() as budget:
            proposed = planner.plan(*args, self._outcomes(day))
            budget.required = True
            checked = guard(proposed, *args)
        return [self._pack(did, (eco, pkg), text) for did, eco, pkg, text in checked]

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
            self.releases[pkg].remove((key, text, self.needs.get((pkg, key), [])))
            self.yanked.add(number)
        else:
            if key in self.catalog[pkg]:
                conflict("already_released")
            text = body["version"]
            self.release_number[pkg, text] = len(self.release_rows)
            self.release_rows.append((pkg, key, text))
            self.catalog[pkg][key] = text
            body = dict(body, requires=body.get("requires", []))
            edges = [((pkg[0], edge["package"]), bounds(pkg[0], edge["range"]))
                     for edge in body["requires"]]
            if edges:
                self.needs[pkg, key] = edges
                for did, dep in self.deployments.items():
                    if dep["packages"].get(pkg) == key:
                        self._graph(did)
                        self.history.update(did, body["day"], self)
            insort(self.releases[pkg], (key, text, edges))
        self.complete.clear()
        self.fixable.pop(pkg, None)
        self.package_fixes.pop(pkg, None)
        return dict(body, ecosystem=pkg[0], version=text)

    def apply(self, action, target, body, replay=False, recorded_plan=None, team=None,
              legacy=False, scan=None, old=False):
        """Check the state before modifying it. Replay skips the planner and response assembly."""
        day = body["day"]
        self.seq += 1
        if day < self.day and (action != "scans" or old or
                               day < max(self.day - 14, self.history.import_day)):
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
            self._publish(body, replay)
            status, result = 201, self.advisory(body["advisory_id"])
        elif action in ("exploited", "amendments", "withdrawal"):
            adv = self.advisories[target]
            if adv["withdrawn_day"] is not None:
                conflict("withdrawn")
            if action == "exploited":
                since = body.get("since", day)
                if since < adv["published_day"]:
                    conflict("before_publication")
                if adv["exploited_day"] is not None:
                    conflict("already_exploited")
                adv["exploited_day"] = since
                self.history.flags[target] = self.seq
            else:
                self._revise(target, body, action == "withdrawal")
            result = self.advisory(target)
        elif action == "acceptances":
            did, aid, until = body["deployment_id"], body["advisory_id"], body["until"]
            self.require_deployment(did, team)
            if aid not in self.history.rows[did][-1].opened:
                conflict("not_exposed")
            periods = self.acceptances[did].setdefault(aid, [])
            if not periods or periods[-1][1] < until:
                periods.append((day, until))
            status, result = 201, {"acceptance": {"deployment_id": did, "advisory_id": aid,
                                                  "from": day, "until": until}}
        elif action in ("scans", "changes"):
            if action == "scans":
                report = self._scan(target, body, scan)
                if self.last_scans[target] == day:
                    self.latest_ref[target] = scan.index if scan else None
                recent = self.observed[target]
                recent.append(((day, self.seq), report))
                if len(recent) > 15:
                    recent[:] = [row for row in recent if row[0][0] >= self.day - 14]
            else:
                self.deployments[target].update({k: v for k, v in body.items() if k != "day"})
                self.history.update(target, day, self)
            if not replay:
                result = self.deployment(target, self.latest_ref[target] if scan else None,
                                         max(day, self.day))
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
            else:
                upgrades = recorded_plan["plan"]["upgrades"]
            if legacy:
                upgrades = [self._pack(u["deployment_id"], ("plain", u["package"]), u["version"])
                            for u in upgrades]
            self.recent = {d: row for d, row in self.recent.items() if d > day - 14}
            self.recent[day] = self.seq, upgrades
            self.planned.add(day)
        else:
            raise Fault()
        self.history.summaries.clear()
        if day > self.day:
            self.history.first.append((day, self.seq))
            self.day = day
        return status, result
