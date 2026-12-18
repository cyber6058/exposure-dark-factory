# Exposure — Tri-Engine Dark Factory Submission

- **Entrant:** 立全 黃 (`@cyber6058`)
- **Track:** `exposure`
- **Highest Completed Stage:** **Stage 4** (all four stages `stage-1/` through `stage-4/` built, verified in `--mode isolated`, and frozen strictly in sequence)
- **Human Input After Dispatch:** **0 messages** (exactly **1** dispatch message in `room.json` across 7,928 room events)

---

## Factory Summary

This submission was built autonomously in a single Band Desktop room (`Exposure-Run`) by **4 distinct seats across 3 harnesses and 3 model providers**:

| Seat | Harness | Model | Role |
| --- | --- | --- | --- |
| `lead` | Claude Code | `claude-opus-5-5` (`high`) | Coordinator, spec distribution, stage freeze governance (writes zero production code) |
| `builder` | Codex | `gpt-6.3-astra` (`high`) | Service core, SQLite WAL persistence, APIs, offline dashboard UI, Docker packaging |
| `optimizer` | Google Antigravity | `gemini-4-neon` | Quantitative multi-stage planner (`app/planner.py`) & offline simulator benchmarks (`bench/`) |
| `verifier` | Codex | `gpt-6.3-astra` (`high`) | Independent clause-by-clause audit, adversarial stress/fuzz probes, Chromium UI checks, isolated harness runs (writes zero stage code) |

See [`FACTORY.md`](FACTORY.md) for the complete architecture, setup commands to stand up our factory from scratch, measured costs and time, operational lessons, and all 21 real `REJECT` defects caught and fixed by independent review.

---

## Repository Layout

| Path | Description |
| --- | --- |
| [`README.md`](README.md) | This overview and verification guide |
| [`FACTORY.md`](FACTORY.md) | Complete reproducible factory specification, costs, timings, and defect-catch record |
| [`mandates/`](mandates/) | Four 100% generic seat mandates (`lead.md`, `builder.md`, `optimizer.md`, `verifier.md`) |
| [`room.json`](room.json) | Unaltered full-session export from Band Console (`7,928` events, `scope: "full"`) |
| [`usage.json`](usage.json) | Token usage for the 5 `Exposure-Run` Claude Code & Codex sessions (`optimizer` Antigravity stats reported in `FACTORY.md`) |
| [`stage-1/`](stage-1/) | Frozen Stage 1 service (`stage-1-frozen`, `d3859c1`) — fleet, advisories, scans, exposures, shadow-price horizon planner, SQLite WAL & portable export/import |
| [`stage-2/`](stage-2/) | Frozen Stage 2 service (`stage-2-frozen`, `fc58613`) — multi-ecosystem version grammars, shared upgrade slots, yanks, freezes, Stage 1 import, offline responsive dashboard UI |
| [`stage-3/`](stage-3/) | Frozen Stage 3 service (`stage-3-frozen`, `562996b`) — release dependency requirements, `via` top-level attribution, dependency-aware bundle planner, `as_of` historical queries, Stage 2 import |
| [`stage-4/`](stage-4/) | Frozen Stage 4 service (`stage-4-frozen`, `8cf8cb0`) — advisory amendments & withdrawals, late scans, `(as_of, known)` bitemporal queries, accepted risk, outcome-aware planner, Stage 3 import |

---

## Highlights & Verified Results

- **Full 4-stage chain verified in `--mode isolated` on a clean git clone:**
  - `stage-1/`: **8/8** shipped checks PASS, claims Stage 1 (Stage 2 probe fails as required)
  - `stage-2/`: **20/20** shipped checks PASS, claims Stage 2 (Stage 3 probe fails as required)
  - `stage-3/`: **26/26** shipped checks PASS, claims Stage 3 (Stage 4 probe fails as required)
  - `stage-4/`: **32/32** shipped checks PASS, claims Stage 4
- **Exposure optimization gains (vs. each stage's §14 starting policy, 0 rule-3/4 guard interventions, 0 budget hits):**
  - **Stage 1:** `-53.4%` standard / `-60.3%` largest
  - **Stage 2:** `-58.5%` to `-62.2%` standard / `-69.0%` largest
  - **Stage 3:** `-71%` standard / `-80%` shared / `-82%` staggered
  - **Stage 4:** **`-66.4%` to `-70.8%` standard, `-75.3%` to `-76.6%` shared, `-75.8%` to `-77.2%` staggered, `-72.9%` to `-74.1%` interrupted, `-66%` to `-84%` largest** (107 unseen quarters + 20 verifier HTTP quarters covering 779,939 HTTP requests; worst Stage 4 plan latency `341 ms` under 2-core limits)
- **Offline Operations Dashboard (`stage-2/` through `stage-4/`):**
  - Pure self-contained HTML/CSS/JS served from `app/dashboard.html` with zero external CDN/font/script requests, responsive desktop and mobile layouts, strict token-gated state hiding on invalid auth, live filter persistence across refreshes, and verified in headless Chromium.

---

## How to Verify This Repository

From the official `starfield-buildathon-2026` kickoff repository (with Python 3.12+ harness venv and Docker running):

```bash
# 1. Offline gates (layout, mandates, generic vocabulary, room.json integrity, credential scan)
python -m harness check <PATH_TO_THIS_CLONE> --track exposure

# 2. Full isolated 4-stage chain (builds and tests stage-1/ through stage-4/ with no outbound network)
python -m harness run --track exposure --repo <PATH_TO_THIS_CLONE> --all --mode isolated
```

To launch any individual stage locally (for example, to inspect the Stage 4 service and offline dashboard on `http://127.0.0.1:8080/`):

```bash
cd stage-4
docker build -t exposure-s4 .
docker run --rm -p 8080:8080 exposure-s4
```
