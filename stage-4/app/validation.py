"""Strict wire format checks. Domain conflicts are checked only after retries."""
import json
import re
from .versions import parse, ECOSYSTEMS

ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


class Fault(Exception):
    def __init__(self, status=422, code="validation_failed"):
        self.status = status
        self.code = code

    def response(self):
        return self.status, {"error": {"code": self.code, "message": self.code.replace("_", " ")}}


def check(condition):
    if not condition:
        raise Fault()


def unique_object(items):
    obj = dict(items)
    check(len(obj) == len(items))
    return obj


def decode(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise Fault() from None


def fields(obj, required, optional=""):
    check(type(obj) is dict)
    keys = set(required.split())
    check(keys <= obj.keys() <= keys.union(optional.split()))


def integer(value, low=0, high=None):
    check(type(value) is int and low <= value and (high is None or value <= high))


def token(value):
    check(type(value) is str and value and not re.search(r"[\ud800-\udfff]", value))


def matches(pattern, value):
    check(type(value) is str and pattern.fullmatch(value))


def package(item):
    matches(PACKAGE, item["package"])
    eco = item.get("ecosystem", "plain")
    check(eco in ECOSYSTEMS)
    return eco, item["package"]


def version(eco, value):
    try:
        return parse(eco, value)
    except ValueError:
        raise Fault() from None


def windows(values):
    check(type(values) is list and 1 <= len(values) <= 7)
    for value in values:
        integer(value, 0, 6)
    check(len(set(values)) == len(values))


def reset(body):
    fields(body, "teams deployments feed_token scanner_token ops_token")
    check(type(body["teams"]) is list and type(body["deployments"]) is list)
    tokens = [body[k + "_token"] for k in ("feed", "ops", "scanner")]
    teams, deployments = set(), set()
    for team in body["teams"]:
        fields(team, "team_id token")
        tid = team["team_id"]
        matches(ID, tid)
        check(tid not in teams)
        teams.add(tid)
        tokens.append(team["token"])
    for value in tokens:
        token(value)
    check(len(set(tokens)) == len(tokens))
    for dep in body["deployments"]:
        fields(dep, "deployment_id team_id criticality windows")
        did = dep["deployment_id"]
        matches(ID, did)
        matches(ID, dep["team_id"])
        check(did not in deployments and dep["team_id"] in teams)
        deployments.add(did)
        integer(dep["criticality"], 1, 5)
        windows(dep["windows"])


def bounds(eco, interval):
    fields(interval, "introduced fixed")
    lo, hi = (version(eco, v) if v is not None else None
              for v in (interval["introduced"], interval["fixed"]))
    check(lo is None or hi is None or lo < hi)
    return lo, hi


def mutation(action, body, legacy=False, previous=False, *, advisory=None, old=False):
    optional = "" if legacy else "ecosystem"
    check(not legacy or action not in ("freezes", "yanks"))
    check(type(body) is dict)
    integer(body.get("day"))
    if action == "tokens":
        fields(body, "token day", "team_id role")
        check(len(body) == 3)
        token(body["token"])
        if "role" in body:
            check(body["role"] in ("feed", "scanner"))
        else:
            matches(ID, body["team_id"])
    elif action in ("releases", "yanks"):
        if action == "releases" and not (legacy or previous):
            optional += " requires"
        fields(body, "package version day", optional)
        eco, name = package(body)
        version(eco, body["version"])
        if "requires" in body:
            edges = body["requires"]
            check(type(edges) is list and len(edges) <= 10)
            seen = {name}
            for edge in edges:
                fields(edge, "package range")
                matches(PACKAGE, edge["package"])
                check(edge["package"] not in seen)
                seen.add(edge["package"])
                bounds(eco, edge["range"])
    elif action == "freezes":
        fields(body, "deployment_id day from until")
        matches(ID, body["deployment_id"])
        integer(body["from"], body["day"])
        integer(body["until"], body["from"])
    elif action == "advisories":
        fields(body, "advisory_id package ranges severity likelihood day", optional)
        matches(ID, body["advisory_id"])
        eco, _ = package(body)
        integer(body["severity"], 0, 100)
        integer(body["likelihood"], 0, 1000)
        ranges = body["ranges"]
        check(type(ranges) is list and 1 <= len(ranges) <= 10)
        for interval in ranges:
            bounds(eco, interval)
    elif action == "exploited":
        fields(body, "day", "" if old else "since")
        if "since" in body:
            integer(body["since"], 0, body["day"])
    elif action == "withdrawal":
        check(not old)
        fields(body, "day")
    elif action == "amendments":
        check(not old)
        fields(body, "day", "ranges severity")
        check(len(body) >= 2)
        if "severity" in body:
            integer(body["severity"], 0, 100)
        if "ranges" in body:
            ranges = body["ranges"]
            check(type(ranges) is list and 1 <= len(ranges) <= 10)
            for interval in ranges:
                bounds(advisory["ecosystem"], interval)
    elif action == "acceptances":
        check(not old)
        fields(body, "deployment_id advisory_id until day")
        matches(ID, body["deployment_id"])
        matches(ID, body["advisory_id"])
        integer(body["until"], body["day"])
    elif action == "scans":
        fields(body, "day packages")
        check(type(body["packages"]) is list)
        seen = set()
        for item in body["packages"]:
            fields(item, "package version", optional)
            pkg = package(item)
            version(pkg[0], item["version"])
            check(pkg not in seen)
            seen.add(pkg)
    elif action == "changes":
        fields(body, "day", "criticality windows")
        check(len(body) >= 2)
        if "criticality" in body:
            integer(body["criticality"], 1, 5)
        if "windows" in body:
            windows(body["windows"])
    elif action == "plans":
        fields(body, "day slots")
        integer(body["slots"], 0, 1000)
    else:
        raise Fault()


def as_of(query, fleet):
    if "as_of" not in query:
        return fleet.day
    values = query["as_of"]
    check(len(values) == 1 and re.fullmatch("[0-9]+", values[0]))
    day = int(values[0])
    integer(day, fleet.history.floor, fleet.day)
    return day


def read_time(query, fleet):
    day = as_of(query, fleet)
    if "known" not in query:
        return day, None
    values = query["known"]
    check("as_of" in query and len(values) == 1 and re.fullmatch("[0-9]+", values[0]))
    known = int(values[0])
    integer(known, max(day, fleet.history.import_day), fleet.day)
    return day, fleet.history.boundary(known)


def page(query):
    for key in ("deployment_id", "limit", "after", "ecosystem"):
        if key in query:
            check(len(query[key]) == 1)
    raw_limit = query.get("limit", ["100"])[0]
    check(re.fullmatch("[0-9]+", raw_limit))
    significant = raw_limit.lstrip("0")
    check(1 <= len(significant) <= 3 and int(significant) <= 500)
    cursor = "", ""
    if "after" in query:
        cursor = tuple(query["after"][0].split("/"))
        check(len(cursor) == 2)
        for item in cursor:
            matches(ID, item)
    eco = query.get("ecosystem", [None])[0]
    check(eco is None or eco in ECOSYSTEMS)
    return int(significant), cursor, eco


ROUTES = {
    ("POST", "/acceptances"): ("acceptances", ("team", "ops")),
    ("POST", "/advisories/*/amendments"): ("amendments", ("feed",)),
    ("POST", "/advisories/*/withdrawal"): ("withdrawal", ("feed",)),
    ("POST", "/yanks"): ("yanks", ("feed",)),
    ("POST", "/freezes"): ("freezes", ("ops", "team")),
    ("POST", "/releases"): ("releases", ("feed",)),
    ("POST", "/advisories"): ("advisories", ("feed",)),
    ("POST", "/advisories/*/exploited"): ("exploited", ("feed",)),
    ("POST", "/deployments/*/scans"): ("scans", ("scanner",)),
    ("POST", "/deployments/*/changes"): ("changes", ("ops",)),
    ("POST", "/tokens"): ("tokens", ("ops",)),
    ("POST", "/plans"): ("plans", ("ops",)),
    ("GET", "/advisories/*"): ("advisory", ("ops",)),
    ("GET", "/deployments/*"): ("deployment", ("ops", "team")),
    ("GET", "/exposures"): ("exposures", ("ops", "team")),
    ("GET", "/summary"): ("summary", ("ops",)),
}


def resolve(fleet, method, path, role, team=None):
    parts = path.split("/")
    target = None
    if len(parts) >= 3 and parts[1] in ("deployments", "advisories"):
        target, parts[2] = parts[2], "*"
    route = ROUTES.get((method, "/".join(parts)))
    if route is None:
        raise Fault(404, "not_found")
    action, allowed = route
    if role not in allowed:
        raise Fault(403, "forbidden")
    if target is not None:
        if parts[1] == "deployments":
            fleet.require_deployment(target, team)
        elif target not in fleet.advisories:
            raise Fault(404, "not_found")
    return action, target
