"""Section 14 reference policy and independent plan constraints."""
from bisect import bisect_left, bisect_right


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


def candidates(day, deployments, releases, advisories, exposures, selected):
    # Cache by advisory and installed version, shared across deployments.
    targets = {}
    for exposure in exposures:
        did, aid = exposure["deployment_id"], exposure["advisory_id"]
        dep, advisory = deployments[did], advisories[aid]
        package = advisory["package"]
        if (did, package) in selected or day % 7 not in dep["windows"]:
            continue
        current = dep["packages"][package]
        key = aid, current
        if key not in targets:
            targets[key] = first_fix(releases[package], current, advisory["ranges"])
        target = targets[key]
        if target is not None:
            weight = dep["criticality"] * advisory["severity"]
            if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day:
                weight *= 10
            if day > exposure["fix_by"]:
                weight *= 5
            yield -weight, did, aid, package, target


def plan(day, slots, deployments, releases, advisories, exposures):
    if not slots:
        return []
    selected = {}
    rows = candidates(day, deployments, releases, advisories, exposures, selected)
    for _, did, _, package, version in sorted(rows):
        selected.setdefault((did, package), (did, package, version))
        if len(selected) == slots:
            break
    return list(selected.values())


def guard(proposed, day, slots, deployments, releases, advisories, exposures):
    """Keep legal proposals in order. Fill remaining slots with available fixes."""
    selected = {}
    if not slots:
        return []
    for entry in proposed:
        if not isinstance(entry, (tuple, list)) or len(entry) != 3:
            continue
        did, package, version = entry
        if not isinstance(did, str) or not isinstance(package, str):
            continue
        dep = deployments.get(did)
        if not dep or day % 7 not in dep["windows"] or package not in dep["packages"]:
            continue
        if (type(version) is not tuple or len(version) != 3
                or any(type(n) is not int for n in version)
                or version <= dep["packages"][package] or version not in releases[package]):
            continue
        selected.setdefault((did, package), (did, package, version))
        if len(selected) == slots:
            return list(selected.values())
    # Rule 4 requires any allowed closing upgrade. A released fix exists
    # beyond the installed version exactly when the last fix is newer.
    fixes = {}
    for aid, adv in advisories.items():
        package = adv["package"]
        target = last_fix(releases.get(package, ()), adv["ranges"])
        if target is not None:
            fixes[aid] = package, target
    if not fixes:
        return list(selected.values())
    for exposure in exposures:
        fix = fixes.get(exposure["advisory_id"])
        if fix is None:
            continue
        package, target = fix
        did = exposure["deployment_id"]
        if (did, package) in selected:
            continue
        dep = deployments[did]
        if day % 7 not in dep["windows"] or target <= dep["packages"][package]:
            continue
        selected[did, package] = did, package, target
        if len(selected) == slots:
            break
    return list(selected.values())
