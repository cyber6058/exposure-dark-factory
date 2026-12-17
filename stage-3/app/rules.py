"""Exact simultaneous upgrade checks on parsed ecosystem version keys."""
from .versions import parse


def holds(key, bounds):
    lo, hi = bounds
    return key is not None and (lo is None or lo <= key) and (hi is None or key < hi)


def broken(running, moved, needs):
    """Check both ends of changed edges in the resulting deployment."""
    lookup = callable(needs)
    for pkg, key in running.items():
        edges = needs(pkg, key) if lookup else needs.get((pkg, key), ())
        for dep, bounds in edges:
            if pkg in moved or dep in moved:
                actual = running.get(dep)
                if not holds(actual, bounds):
                    return pkg, key, dep, bounds, actual
    return None


def slot_cost(upgrades):
    """Output tuples. Aliases of the same shared target pay only once."""
    plain = 0
    shared = set()
    for _, eco, name, text in upgrades:
        if eco == "plain":
            plain += 1
        else:
            shared.add((eco, name, parse(eco, text)))
    return plain + len(shared)


def requirements(deployments, releases):
    """Include installed versions even after their releases were withdrawn."""
    needs = {(p, k): edges for p, rows in releases.items() for k, _, edges in rows if edges}
    for dep in deployments.values():
        for p, edges in dep.get("requirements", {}).items():
            if edges:
                needs[p, dep["packages"][p]] = edges
    return needs


def closing_set(running, moved, needs, releases, key, targets, remaining, paid=(), *, fewest=False):
    """Return additional moves for one eligible deployment, or None.

    running already includes moved. targets contains parsed version keys.
    paid contains (package, version key) pairs of shared targets. Every
    violation touches a fixed endpoint, so any repair must move its other
    endpoint. Recursion fixes one more package and slots never decrease.
    """
    if key in moved or key not in running or remaining < 0:
        return None
    fixed = set(moved)
    state = dict(running)
    choice = {}
    best = None

    def visit(pkg, version, left):
        nonlocal best
        if best is not None and len(choice) + 1 >= len(best):
            return False
        left -= pkg[0] == "plain" or (pkg, version) not in paid
        if left < 0:
            return False
        fixed.add(pkg)
        state[pkg] = choice[pkg] = version
        issue = broken(state, fixed, needs)
        if issue is None:
            best = choice.copy()
            stop = not fewest or len(best) == 1
        else:
            stop = False
            owner, _, dep, bounds, _ = issue
            repair = dep if dep not in fixed else owner
            if repair in running and repair not in fixed:
                for target, _, _ in releases.get(repair, ()):
                    if target <= running[repair] or (repair == dep and not holds(target, bounds)):
                        continue
                    if visit(repair, target, left):
                        stop = True
                        break
        state[pkg] = running[pkg]
        del choice[pkg]
        fixed.remove(pkg)
        return stop

    available = {v for v, _, _ in releases.get(key, ()) if v > running[key]}
    for target in targets:
        if target in available and visit(key, target, remaining):
            break
    return best
