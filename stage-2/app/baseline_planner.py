"""Section 14 reference policy and independent plan constraints."""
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


def plan(day, slots, deployments, releases, advisories, exposures):
    """Section 14. Once full, keep walking using only already paid targets."""
    if not slots:
        return []
    ranked = []
    all_keys = {p: [k for k, _ in rows] for p, rows in releases.items()}
    texts = {p: dict(rows) for p, rows in releases.items()}
    latest = {}
    for exp in exposures:
        did, aid = exp["deployment_id"], exp["advisory_id"]
        dep, adv = deployments[did], advisories[aid]
        if not eligible(dep, day):
            continue
        pkg = adv["ecosystem"], adv["package"]
        if aid not in latest:
            latest[aid] = last_fix(all_keys.get(pkg, ()), adv["ranges"])
        if latest[aid] is None or latest[aid] <= dep["packages"][pkg]:
            continue
        weight = dep["criticality"] * adv["severity"]
        if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
            weight *= 10
        ranked.append((-weight * (5 if day > exp["fix_by"] else 1), did, aid, pkg))

    selected, paid, shared = {}, set(), {}
    for _, did, aid, pkg in sorted(ranked):
        if (did, pkg) in selected:
            continue
        choices = all_keys if len(paid) < slots else shared
        target = first_fix(choices.get(pkg, ()), deployments[did]["packages"][pkg],
                           advisories[aid]["ranges"])
        if target is None:
            continue
        charge = slot(did, pkg, target)
        if charge not in paid and pkg[0] != "plain":
            insort(shared.setdefault(pkg, []), target)
        paid.add(charge)
        selected[did, pkg] = did, *pkg, texts[pkg][target]
    return list(selected.values())


def guard(proposed, day, slots, deployments, releases, advisories, exposures):
    """Validate independently, accepting shared upgrades even at capacity."""
    if not slots:
        return []
    selected, paid = {}, set()
    lookup = {p: {text: key for key, text in rows} for p, rows in releases.items()}
    for entry in proposed:
        if not isinstance(entry, (tuple, list)) or len(entry) != 4 or not all(
                isinstance(x, str) for x in entry):
            continue
        did, eco, name, text = entry
        pkg = eco, name
        dep = deployments.get(did)
        if not dep or not eligible(dep, day) or (did, pkg) in selected:
            continue
        target = lookup.get(pkg, {}).get(text)
        current = dep["packages"].get(pkg)
        if current is None or target is None or target <= current:
            continue
        charge = slot(did, pkg, target)
        if len(paid) == slots and charge not in paid:
            continue
        paid.add(charge)
        selected[did, pkg] = tuple(entry)
    if len(paid) < slots:
        # One search per advisory suffices even across thousands of deployments.
        keys = {p: [k for k, _ in rows] for p, rows in releases.items()}
        texts = {p: dict(rows) for p, rows in releases.items()}
        fixes = {}
        for aid, adv in advisories.items():
            pkg = adv["ecosystem"], adv["package"]
            target = last_fix(keys.get(pkg, ()), adv["ranges"])
            if target is not None:
                fixes[aid] = pkg, target
        if fixes:
            for exp in exposures:
                fix = fixes.get(exp["advisory_id"])
                if not fix:
                    continue
                pkg, target = fix
                did = exp["deployment_id"]
                dep = deployments[did]
                if ((did, pkg) in selected or not eligible(dep, day)
                        or target <= dep["packages"][pkg]):
                    continue
                selected[did, pkg] = did, *pkg, texts[pkg][target]
                paid.add(slot(did, pkg, target))
                if len(paid) == slots:
                    break
    return list(selected.values())
