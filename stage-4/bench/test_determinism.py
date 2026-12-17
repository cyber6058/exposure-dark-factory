"""Verify bit-for-bit PYTHONHASHSEED determinism across all 4 world_4 profiles."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

STAGE4_DIR = Path(__file__).resolve().parent.parent


def _run_child(profile: str) -> None:
    sys.path.insert(0, str(STAGE4_DIR / "bench"))
    sys.path.insert(0, str(STAGE4_DIR))
    import benchmark as b  # noqa: E402
    import world_4 as sim  # noqa: E402
    from app import planner  # noqa: E402

    q = sim.make_quarter(1, profile=profile)
    svc = b.InProcessServiceV4(planner.plan, check_guard=False)
    plans = []
    orig = svc.post

    def hook(path, tok, body, key):
        st, res = orig(path, tok, body, key)
        if path == "/plans":
            plans.append(res["plan"]["upgrades"])
        return st, res

    svc.post = hook
    res = sim.World(q, svc).play()
    raw = json.dumps(plans, separators=(",", ":")).encode()
    print(f"{res.loss} {len(raw)} {hashlib.sha256(raw).hexdigest()}")


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "--child":
        _run_child(sys.argv[2])
        return

    for profile in ("standard", "shared", "staggered", "interrupted"):
        digests = []
        for seed in ("1", "42", "99999"):
            env = dict(os.environ, PYTHONHASHSEED=seed)
            out = subprocess.check_output(
                [sys.executable, "-B", __file__, "--child", profile],
                env=env,
                text=True,
            ).strip()
            digests.append((seed, out))
        vals = {v for _, v in digests}
        assert len(vals) == 1, f"Non-deterministic across PYTHONHASHSEED on {profile}: {digests}"
        loss, nbytes, sha = digests[0][1].split()
        print(
            f"PASS PYTHONHASHSEED=1,42,99999 profile={profile:11s} loss={int(loss):>11,d} "
            f"bytes={nbytes} sha256={sha[:16]}"
        )


if __name__ == "__main__":
    main()
