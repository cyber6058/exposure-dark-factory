# Dark Factory — Tri-Engine 4-Seat Autonomous Software Factory

This document explains how to stand up, operate, and reproduce our 4-seat autonomous software factory in Band Desktop, the engineering choices behind it, what broke and how we fixed it, our exact measured time and model usage, and how the factory caught and eliminated defects without human intervention.

Everything in [`mandates/`](mandates/) is 100% problem-agnostic: another team can copy the four mandate files unchanged, run the four `band agent create` commands below, and point this factory at any sequential multi-stage systems or optimization problem.

---

## 1. Factory Topology & Seat Ownership

We built a **4-seat, 3-harness, 3-provider** factory where every seat owns a disjoint responsibility and communicates strictly via Band `@handle` messages and shared Work tasks:

| Seat | Mandate | Harness | Model & Effort | Exclusive Ownership |
| --- | --- | --- | --- | --- |
| **`lead`** | [`mandates/lead.md`](mandates/lead.md) | Claude Code (`claude-code-cli`) | `claude-opus-5-5` (`high`) | Architecture decisions, verbatim spec distribution, strict stage isolation & annotated freeze tags (`stage-N-frozen`), defect routing, zero production code edits |
| **`builder`** | [`mandates/builder.md`](mandates/builder.md) | Codex (`codex-app-server`) | `gpt-6.3-astra` (`high`) | Core service, storage/WAL persistence, HTTP APIs, schema/validation, offline browser UI, `Dockerfile`, `RUN.md`, unit tests; never edits `planner.py` after handoff |
| **`optimizer`** | [`mandates/optimizer.md`](mandates/optimizer.md) | Google Antigravity (`acp`) | `gemini-4-neon` (1M context) | Quantitative policy & optimization engine (`app/planner.py`) and reproducible offline simulation/robustness/determinism benchmarks (`bench/`); never edits service plumbing |
| **`verifier`** | [`mandates/verifier.md`](mandates/verifier.md) | Codex (`codex-app-server`) | `gpt-6.3-astra` (`high`) | Independent clause-by-clause spec audit, adversarial stress/fuzz probes (written outside stage folders), headless Chromium UI checks, and official host + `--mode isolated` harness runs; **never edits any file inside `stage-N/`** |

### Why this exact architecture?
1. **Tri-provider diversity & quota resilience.** Splitting across Anthropic (`claude-opus-5-5`), OpenAI (`gpt-6.3-astra`), and Google (`gemini-4-neon`) prevents single-provider cognitive blind spots and spreads load across three independent subscription quotas. Cross-family review proved decisive: Codex `verifier` repeatedly constructed adversarial worst-case inputs that broke both Codex `builder` and Antigravity `optimizer` implementations before isolated sign-off.
2. **Disjoint file ownership enables real parallelism without merge conflicts.** At the start of each stage, `builder` copies the previous frozen stage, lands the versioned planner interface + reference stub first, and hands exclusive ownership of `app/planner.py` and `bench/` to `optimizer`. From that point on, `builder` builds the full service/UI/storage while `optimizer` iterates against the simulator offline and `verifier` writes adversarial probes in `band-work/checks/probes-sN/`.
3. **Hard separation between implementation and verification.** `verifier` is prohibited by mandate from editing `stage-N/`. Every defect must be proved with an exact commit SHA, violated spec clause, deterministic reproduction command, and log excerpt, then routed back to `builder` or `optimizer` for a root-cause fix.
4. **Serial Docker slot coordination.** Because isolated container tests enforce strict CPU/memory caps (`2 vCPU`, `3 GiB RAM`) and per-request latency deadlines (`< 1 s`), seats explicitly negotiate exclusive Docker ownership in room chat (`"Docker is free on my side"`) so heavy container runs never contend for CPU.

---

## 2. Standing Up This Factory From Scratch

### Prerequisites
- **OS tested:** Windows 11 (`NT 10.0.26300`) with **WSL2 (Ubuntu)** and **Docker Desktop** (WSL2 backend enabled for Ubuntu). On macOS/Linux, run the harness directly without the `wsl -d Ubuntu` wrapper.
- **Band Desktop:** v0.6.3 signed in (`band preflight` all green).
- **Local coding CLIs:** Claude Code (`2.1.336`), Codex CLI (`0.177.3`), and Google Antigravity CLI (`agy 1.5.21`).
- **Clean global agent config:** Verify no global `~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, or workspace memory leaks exist before starting a graded run.

### Step 1 — Set up the isolated harness environment (WSL2)
```bash
# Inside WSL2 Ubuntu (avoids Windows backslash path issues inside Linux Docker containers)
curl -LsSf https://astral.sh/uv/install.sh | sh
uv venv --python 3.12 ~/dark-factory-venv
uv pip install --python ~/dark-factory-venv/bin/python -r <KICKOFF_REPO>/harness/requirements.txt
~/dark-factory-venv/bin/python -m playwright install chromium

# Pre-build the isolated runner image once so every isolated check runs in seconds
cd <KICKOFF_REPO>
docker build -t df-harness-runner -f harness/Dockerfile harness
```

### Step 2 — Create the 4 Band Desktop seats
All four seats share `<WORKSPACE>` as `--cwd` (so every spec, result repo, and check folder sits inside the workspace boundary without needing `files_outside_workspace`), using distinct `--session` scopes:

```powershell
$ws = "<WORKSPACE>"          # e.g. C:\Users\huang\project\dark-factory
$m  = "<MANDATES_DIR>"       # path containing lead.md, builder.md, optimizer.md, verifier.md

# 1. Lead (Claude Code, claude-opus-5-5)
band agent create --name lead --handle lead --cwd $ws `
  --transport claude-code-cli --runtime-auth subscription `
  --runtime-model claude-opus-5-5 --runtime-effort high `
  --claude-context-mode local_config --claude-permission-mode bypassPermissions `
  --instructions-file "$m\lead.md"

# 2. Builder (Codex, gpt-6.3-astra)
band agent create --session dark-factory-builder --name builder --handle builder --cwd $ws `
  --transport codex-app-server --runtime-auth subscription `
  --runtime-model gpt-6.3-astra --runtime-effort high `
  --runtime-approval never --runtime-sandbox danger-full-access `
  --instructions-file "$m\builder.md"

# 3. Optimizer (Google Antigravity ACP, gemini-4-neon)
band agent create --session dark-factory-optimizer --name optimizer --handle optimizer --cwd $ws `
  --transport acp --acp-registry-id antigravity-acp `
  --spawn-command "$env:LOCALAPPDATA\agy\bin\agy.exe" `
  --spawn-arg=acp --spawn-arg=--dangerously-skip-permissions `
  --runtime-model gemini-4-neon `
  --instructions-file "$m\optimizer.md"

# 4. Verifier (Codex, gpt-6.3-astra)
band agent create --session dark-factory-verifier --name verifier --handle verifier --cwd $ws `
  --transport codex-app-server --runtime-auth subscription `
  --runtime-model gpt-6.3-astra --runtime-effort high `
  --runtime-approval never --runtime-sandbox danger-full-access `
  --instructions-file "$m\verifier.md"
```

### Step 3 — Initialize a fresh result repo & dispatch once
```powershell
mkdir "$ws\band-work\result\mandates", "$ws\band-work\checks"
copy "$m\*.md" "$ws\band-work\result\mandates\"
git -C "$ws\band-work\result" init -b main
git -C "$ws\band-work\result" add mandates
git -C "$ws\band-work\result" commit -m "chore: initialize result repo with generic factory mandates"
```
Open a **brand-new Band Desktop room**, add only `lead`, `builder`, `optimizer`, and `verifier`, and send **one single dispatch message** to `@lead` naming the workspace paths, spec file sequence, simulator paths (strictly instructing `@lead` not to open stage `N+1` until stage `N` is verified in `--mode isolated` and frozen), and the isolated harness invocation. After dispatch, send **zero human messages** into the room.

---

## 3. What We Tried That Failed (and How We Fixed It)

1. **Band's bundled `agy_acp_server.exe` failed on Windows.**
   Probing Band's built-in `antigravity-acp` v1.4.0 binary failed with `Failed to initialize conversation at ws://localhost:52420/`. Switching `--spawn-command` to the locally installed `agy.exe` with `--spawn-arg=acp --spawn-arg=--dangerously-skip-permissions` initialized cleanly on the first probe and ran 1,291 autonomous tool calls with zero permission stalls.
2. **Claude Code `--claude-context-mode bare` rejects OAuth subscriptions.**
   Band's dry-run probe rejected `bare` + `subscription` because a bare runtime skips the system keychain. We switched to `local_config` after auditing that `~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, and project memory directories were completely empty.
3. **Windows `python -m harness --mode isolated` path-separator mismatch.**
   `harness/cli.py` passes `str(path.relative_to(ROOT))` into the Linux `df-harness-runner` container; on native Windows this yields backslashes (`challenges\exposure\test\stage_1`) that Linux `pytest` rejects. Running the harness from WSL2 Ubuntu (`Python 3.12` venv) against Docker Desktop's WSL2 daemon eliminated the issue completely and matched Linux judging parity.
4. **Initial model lineup upgraded after rehearsal.**
   Our 10-minute `toy` rehearsal used `claude-sonnet-5-5` for `optimizer` and `gpt-6.2-sol` for `verifier`. Before starting the graded room, we upgraded `optimizer` to Google Antigravity `gemini-4-neon` (1M context window, independent quota) and `verifier` to `gpt-6.3-astra` (`high`). That upgrade directly produced 21 deep adversarial rejections and -66% to -84% Stage 4 quarter-loss reductions.
5. **Docker Desktop credential helper hiccup during Stage 2 isolated check.**
   During Stage 2's first isolated verification, Docker Desktop's Windows credential helper failed (`error getting credentials - err: exit status 1`) while building the frozen Stage 1 upgrade source. `verifier` stopped cleanly, escalated to `@lead` (never the human), verified an empty `DOCKER_CONFIG=$HOME/.docker-nocreds` configuration on the exact frozen commit `fc58613`, and carried that clean workaround forward for Stages 3 and 4.
6. **Provider rate limits hit mid-run (zero-steering recovery).**
   Because `lead` receives task-follow notifications across a 7,928-event room, its Claude Code 5-hour subscription window hit 100% twice (`2026-12-17 08:20Z` near the end of Stage 2 and `13:35Z` near the end of Stage 4), and `optimizer` hit its 3-hour Antigravity quota right after committing Stage 4's planner (`68fef9f` at `13:30Z`). After the quota window reset, a plain `band restart` refused to redeliver queued messages to the rate-limit-interrupted Claude session (`Band cannot verify that this request was not submitted`). We recovered purely at the Band daemon layer via `band runtime new-conversation --as cyber6058/lead --runtime-session <id> --confirm-new-conversation` — preserving all shared tasks and room state, starting a clean low-context Claude session, and posting **zero human messages** into the room (`room.json` contains exactly **1** human message total).
7. **Self-correction on repo governance.**
   Early in Stage 1 (`06:38Z`), `lead` briefly opened Task #5 asking `builder` to draft `README.md` and `FACTORY.md`. Within 85 seconds (`06:40Z`), the band caught that the participant guide requires entrants to author `README.md` and `FACTORY.md` personally, cancelled Task #5, and never wrote either file into the repo.

---

## 4. How the Factory Catches & Recovers From Bad Work

Rather than trusting the shipped sample tests (only 3–9% of the judging suite), `verifier` converted every stage spec into an independent clause checklist and built dedicated stress, fuzz, migration, SIGKILL crash-recovery, and headless Chromium probes under `band-work/checks/probes-s1..s4/`. Across the 4 stages, **`verifier` issued 21 formal `REJECT` verdicts** backed by exact SHAs and reproducible commands, forcing root-cause architectural fixes before any stage was frozen.

### Highlights of real defects caught and eliminated

| Stage | Rejected SHA | Defect Caught by `@verifier` (Clause) | Fix SHA & Owner | Measured Improvement |
| --- | --- | --- | --- | --- |
| **1** | `38668e9` | **Tampered import accepted (§13):** 11 of 12 forged/contradictory export journals with recomputed checksums returned `204` instead of `422` | `951f89a` (`builder`) | Deterministic replay validation; 17/17 contradictory histories return `422` with unchanged state |
| **1** | `951f89a` | **180-day import timeout (§2):** re-running planner during import took **24.44 s** vs 10 s limit | `d1bae0b` (`builder`, guided by `lead`) | Decoupled stored-plan verification from planner execution: **24.44 s → 0.25 s (96× faster)** |
| **1** | `faa193d`, `8b4bed1` | **Adversarial crossing-ranges planner timeout (§2):** 300 deployments × 301 versions took **12.53–13.38 s** vs 1 s limit | `d85b521` (`optimizer`) | Deduplicated target candidates by closure bitmask: **13.38 s → 53.8 ms (249× faster)** |
| **1** | `d85b521` | **Unreleased-gap guard (2.53 s) & weekly-release import (19.36 s) (§2):** repeated linear scans across 180k exposures | `1e807c4` (`builder`) | Indexed newest unaffected releases: **2.53 s → 82.6 ms** and **19.36 s → 261 ms** |
| **1** | `1e807c4` | **No-fix (`fixed=null`) loss regression:** proactive spare-slot upgrades increased loss by **+3.25% to +5.00%** vs §14 baseline | `d3859c1` (`optimizer`) | Gated spare-slot upgrades on bounded fixes & safe latest release; zero regressions |
| **2** | `04b32aa` | **180-day wide shared-plan import (§2):** 1,620,000 upgrades with 64-char names took **19.22 s** vs 10 s limit | `72236e0` (`builder`) | Stable plan references in journal: **19.22 s → 2.00 s (9.6× faster)** |
| **2** | `72236e0` | **54k-scan export exceeded 512 MiB unpack cap (578.8 MB → `422`) + 50-way concurrent retry burst (3.08 s > 1 s) (§2/§13)** | `46a5893`, `fc58613` (`builder`) | Interned individual exact scan package entries & cached retry bytes outside writer lock; 54k unique-tag import fell from **28.98 s → 1.36 s**, 50-way retries **3.08 s → 677 ms** |
| **3** | `4017672`, `64d68de` | **20-package dependency chain with missing leaf timed out (>2 s / >15 s) (§2):** exponential branching on equal & unequal bounds | `d3a4512`, `1d24868` (`builder`) | Collapsed equivalent targets + backwards fixed-point pruning & memoization: **>15,000 ms → 4.9 ms (>3,000× faster)** |
| **3** | `083d13a` | **180-day daily alternating churn import (15.03 s > 10 s) & 50 cold historical summaries (964 ms) (§2/§13)** | `37257f0`, `12cb0fe` (`builder`) | Cached deployment risk transitions & immutable opening maps; 50-way historical summaries **964 ms → 56 ms** |
| **3** | `3e1bd6e` | **Phantom slot accounting on filtered shared star-unions & 2.20 s CPU spike on largest seed 44773 (§2)** | `27f1f9c` (`optimizer`), `562996b` (`builder`) | Fixed star-union slot accounting, memoized Phase-4 rule-4 proofs, maintained sorted planner inputs: largest HTTP quarter peak **294 ms** |
| **4** | `cc0a002` | **53,700 one-day-late scan import took 26.25 s vs 10 s limit (§2/§13)** | `f4e19b2` (`builder`) | Reused version deltas when no later events need replay: **26.25 s → 4.00 s** |
| **4** | `f4e19b2` | **Daily interleaved severity edits disabled fast path (43.21 s > 10 s) (§2/§13)** | `e1a47ea` (`builder`) | Separated membership/coverage replay from severity-only edits: **43.21 s → 2.23–4.34 s** |
| **4** | `ab9be6c` | **300 distinct opening histories × 50 concurrent summaries: 34/50 > 1 s (2.85 s peak) (§2)** | `5c36901` (`builder`) | Bitset-indexed exposure opening days: **2.85 s → 117 ms** |
| **4** | `5c36901` | **Alternating daily coverage (`S4_VARY=1`) narrow intermittent timeout (1.005 s, 5 ms over 1 s limit) (§2)** | `298b7b4`, `8cf8cb0` (`builder`) | Carried opening-day masks incrementally & grouped historical severity weights: **1.005 s → 84–147 ms** |

---

## 5. Measured Collaboration, Time, Cost & Outcomes

### Collaboration evidence (from unaltered `room.json`)
- **Total room events:** `7,928` (`329` agent text messages, `3,209` tool calls, `1,173` reasoning traces)
- **Human messages:** **`1`** (the single initial dispatch at `2026-12-17T06:27:15Z`; zero steering afterwards)
- **Distributed work across all 4 seats (all 12 directed `@handle` edges active):**
  - `lead`: 96 text messages, 527 tool calls (`→ builder 66, → optimizer 50, → verifier 62`)
  - `builder`: 51 text messages, 605 tool calls (`→ lead 45, → optimizer 36, → verifier 44`)
  - `optimizer`: 127 text messages, 1,291 tool calls (`→ lead 54, → builder 43, → verifier 47`)
  - `verifier`: 55 text messages, 786 tool calls (`→ lead 49, → builder 52, → optimizer 39`)

### Wall-clock & active engineering time
- **First to last agent message:** `2026-12-17T06:26:25Z` → `2026-12-18T00:46:20Z` (`18 h 20 m` total span)
- **Quota-wait pauses (>15 min idle gaps):** two subscription reset waits (`180.7 min` + `598.5 min` = `12 h 59 m`)
- **Active engineering time (sum of intervals ≤ 15 min):** **`320.7 minutes` (`5.34 hours`)** to build, optimize, stress-test, and freeze all 4 stages.

### Model usage & cost transparency
[`usage.json`](usage.json) was generated with `harness usage` excluding the 4 earlier `toy`-rehearsal sessions so it reflects **only** the 5 Claude Code + Codex sessions from `Exposure-Run`:

| Seat(s) | Harness & Model | Sessions | Input Tokens | Cache Write | Cache Read | Output Tokens | API-Equivalent Estimate |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `lead` | Claude Code · `claude-opus-5-5` | 3 | 1,862 | 1,454,704 | 134,823,056 | 265,498 | **$39.55** *(official `usage.py` rates)* |
| `builder` + `verifier` | Codex · `gpt-6.3-astra` | 2 | 3,821,884 | 0 | 373,483,161 | 445,757 | **~$197.80** *(unpriced in Dec 5 table; estimated at `gpt-6.2-astra` $8/$0.40/$40 proxy rates)* |
| `optimizer` | Google Antigravity · `gemini-4-neon` | 1 room session | *(not logged by `harness usage`)* | — | — | — | **257.9 active min**, 1,291 tool calls, 394 thought blocks, 127 chat messages *(included under Antigravity subscription; ran locally via `agy.exe acp`)* |

All four seats ran under standard personal subscriptions (Claude, Codex, Google Antigravity) with $0 incremental API billing.

### Final stage outcomes & quantitative planner gains

| Stage | Freeze Tag & Commit | Isolated Harness | Mean Loss Reduction vs Stage §14 Baseline | Guard Interventions / Budget Hits |
| --- | --- | --- | --- | --- |
| **Stage 1** | `stage-1-frozen` (`d3859c1`) | **8/8 PASS** (claimed 1) | `-53.4%` standard, `-60.3%` largest | `0 / 0` (1,530 plans) |
| **Stage 2** | `stage-2-frozen` (`fc58613`) | **20/20 PASS** (claimed 2) | `-58.5%` to `-62.2%` standard, `-69.0%` largest | `0 / 0` (100 scenarios + 207k HTTP calls) |
| **Stage 3** | `stage-3-frozen` (`562996b`) | **26/26 PASS** (claimed 3) | `-71%` standard, `-80%` shared, `-82%` staggered | `0 / 0` (1,620 days) |
| **Stage 4** | `stage-4-frozen` (`8cf8cb0`) | **32/32 PASS** (claimed 4) | **`-66.4%` to `-70.8%` standard, `-75.3%` to `-76.6%` shared, `-75.8%` to `-77.2%` staggered, `-72.9%` to `-74.1%` interrupted, `-66%` to `-84%` largest** | `0 / 0` (107 unseen quarters + 20 verifier HTTP quarters / 779,939 HTTP requests) |
