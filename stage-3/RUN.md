# Exposure · Stage 3

From this directory, build and start the API and dashboard in a POSIX shell.

```sh
docker build -t exposure-3 . && docker run -d --name exposure-3 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-3
```

Check readiness with `curl -fsS http://127.0.0.1:8080/health`. Supply a different port by changing both `PORT` and the port mapping. The Python standard library supplies the HTTP server and SQLite. No network access is needed after the build.

Use `POST /_test/reset` to initialize the fleet. Open [the dashboard](http://127.0.0.1:8080/dashboard) and enter the ops token supplied at reset. Refresh reads the current fleet summary and up to 50 exposures for the selected ecosystem. The page uses only same-origin resources.

To continue a quarter, send the JSON returned by `GET /_test/export` on Stage 1, 2 or 3 to `POST /_test/import`. Success returns 204 and replaces the fleet. Earlier releases have no requirements. Stage 1 packages are plain and Stage 2 packages retain their ecosystem. The original responses, including refusals, replay exactly.

## Dependencies and history

Each release can carry up to ten `requires` entries. `GET /exposures` includes the top-level packages that lead to each exposure in `via`. A cycle with no path from a top-level package produces an empty list. A plan checks all moves on one deployment together, including constraints from installed releases that have since been yanked. Only a scan changes the installed set.

Use `?as_of=12` on `GET /summary`, `GET /deployments/{id}` or `GET /exposures` for an end-of-day view. Earlier scans keep their version spellings. Exploit status, overdue counts and risk use the requested day. Days run from zero through the latest accepted day. After a Stage 2 import, the earliest readable day is the last accepted day in that export. The boundary survives restart and further transfers.

## Storage and recovery

Keep test endpoints on a trusted network. The unauthenticated export contains credentials, full request history and responses. Its SHA-256 checksum detects corruption and does not authenticate the sender.

A single writer commits each operation and its retry response together in SQLite WAL mode with full synchronization. The service replays accepted events on startup and uses saved plan responses without running the optimizer again. Stage 3 stores exact scan entries and ordered package lists once, then refers to them by position. It stores an ordered list of deployment and release references for each successful plan. These references remain stable across scans and yanks, so a retry reconstructs the original release spelling. Import reconstructs responses and refusals before replacing the receiving state. It checks each saved upgrade against the historical fleet, including release availability, shared slots, freezes and maintenance windows. If a plan has unused slots, import also checks whether a group of additional upgrades on one deployment could have closed an exposure. Day-indexed snapshots share unchanged scans and opening dates, so historical reads do not replay events.

State in `/srv/data` survives `docker restart exposure-3` or `docker kill exposure-3` followed by `docker start exposure-3`. To retain it across container removal, add `-v exposure-3-data:/srv/data` to the run options.
