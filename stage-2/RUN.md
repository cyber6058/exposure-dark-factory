# Exposure · Stage 2

From this directory, build and start the API and dashboard in a POSIX shell.

```sh
docker build -t exposure-2 . && docker run -d --name exposure-2 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-2
```

Check readiness with `curl -fsS http://127.0.0.1:8080/health`. Supply a different port by changing both `PORT` and the port mapping. The Python standard library supplies the HTTP server and SQLite. No network access is needed after the build.

Use `POST /_test/reset` to initialize the fleet. Open [the dashboard](http://127.0.0.1:8080/dashboard) and enter the ops token supplied at reset. Refresh reads the current fleet summary and up to 50 exposures for the selected ecosystem. The page uses only same-origin resources.

To continue a Stage 1 quarter, send the JSON returned by its `GET /_test/export` to `POST /_test/import`. The receiver restores original retry responses and treats historical packages as plain. A successful import returns 204 and replaces the fleet.

Keep test endpoints on a trusted network. The unauthenticated export contains credentials, full request history and responses. Its SHA-256 checksum detects corruption and does not authenticate the sender.

A single writer commits each operation and its retry response together in SQLite WAL mode with full synchronization. The service replays accepted events on startup and uses saved plan responses without running the optimizer again. Stage 2 stores exact scan entries and ordered package lists once, then refers to them by position. It stores an ordered list of deployment and release references for each successful plan. These references remain stable across scans and yanks, so a retry reconstructs the original release spelling. Import reconstructs responses and refusals before replacing the receiving state. It checks each saved upgrade against the historical fleet, including release availability, shared slots, freezes and maintenance windows. If a plan has unused slots, import also checks whether any remaining upgrade could have closed an exposure.

State in `/srv/data` survives `docker restart exposure-2` or `docker kill exposure-2` followed by `docker start exposure-2`. To retain it across container removal, add `-v exposure-2-data:/srv/data` to the run options.
