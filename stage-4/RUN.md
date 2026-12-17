# Exposure · Stage 4

From this directory, build and start the API and dashboard in a POSIX shell.

```sh
docker build -t exposure-4 . && docker run -d --name exposure-4 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-4
```

Check readiness with `curl -fsS http://127.0.0.1:8080/health`. Supply a different port by changing both `PORT` and the port mapping. The Python standard library supplies the HTTP server and SQLite. No network access is needed after the build.

Use `POST /_test/reset` to initialize the fleet. Open [the dashboard](http://127.0.0.1:8080/dashboard) and enter the ops token supplied at reset. Refresh reads the current fleet summary and up to 50 exposures for the selected ecosystem. The page uses only same-origin resources.

To continue a quarter, send the JSON returned by `GET /_test/export` on Stage 1, 2, 3 or 4 to `POST /_test/import`. Success returns 204 and replaces the fleet. Stage 1 and 2 releases have no requirements. Stage 1 packages are plain and Stage 2 packages retain their ecosystem. The original responses, including refusals, replay exactly.

## Dependencies and history

Each release can carry up to ten `requires` entries. `GET /exposures` includes the top-level packages that lead to each exposure in `via`. A cycle with no path from a top-level package produces an empty list. A plan checks all moves on one deployment together, including constraints from installed releases that have since been yanked. Only a scan changes the installed set.

Use `?as_of=12` on `GET /summary`, `GET /deployments/{id}` or `GET /exposures` for an end-of-day view. Earlier scans keep their version spellings. Exploit status, overdue counts and risk use the requested day. Days run from zero through the latest accepted day. After a Stage 2 import, the earliest readable day is the last accepted day in that export. The boundary survives restart and further transfers.

## Corrections and accepted risk

A scan may arrive up to 14 days late. It affects the reported packages through the moment before the next scan. Read the corrected history with `GET /exposures?as_of=12`. To see what was known at the end of day 15 about day 12, use `GET /exposures?as_of=12&known=15`. These parameters work on `GET /summary` too. A Stage 3 import keeps its prior history. The export's highest accepted day becomes the earliest allowed scan day and the earliest allowed `known` day.

The feed can post amendments or a withdrawal under `/advisories/{id}`. A changed severity updates the deadline using the original opening day while the exposure remains open. A flag may include an earlier `since` day. The operations team or the deployment's own team can post `deployment_id`, `advisory_id`, `day` and `until` to `/acceptances`. Through the last accepted day inclusive, the exposure stays visible with zero risk and cannot become overdue. Each mutation needs its own `Idempotency-Key`.

The journal orders requests by acceptance. Historical snapshots order changes by reported day and then by acceptance within the day. A late scan replaces only that deployment's affected history. The service keeps earlier snapshots for knowledge queries and reconstructs both timelines on restart. A plan alone never confirms a deployment change.

## Storage and recovery

Keep test endpoints on a trusted network. The unauthenticated export contains credentials, full request history and responses. Its SHA-256 checksum detects corruption and does not authenticate the sender.

A single writer commits each operation and its retry response together in SQLite WAL mode with full synchronization. The service replays accepted events on startup and uses saved plan responses without running the optimizer again. Stage 4 stores exact scan entries and ordered package lists once, then refers to them by position. It stores an ordered list of deployment and release references for each successful plan. These references remain stable across scans and yanks, so a retry reconstructs the original release spelling. Import reconstructs responses and refusals before replacing the receiving state. It checks each saved upgrade against the historical fleet, including release availability, shared slots, freezes and maintenance windows. If a plan has unused slots, import also checks whether a group of additional upgrades on one deployment could have closed an exposure. Day-indexed snapshots share unchanged scans and opening dates, so historical reads do not replay events.

State in `/srv/data` survives `docker restart exposure-4` or `docker kill exposure-4` followed by `docker start exposure-4`. To retain it across container removal, add `-v exposure-4-data:/srv/data` to the run options.
