# Exposure · Stage 1

From this directory, build and start the API in a POSIX shell.

```sh
docker build -t exposure-1 . && docker run -d --name exposure-1 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-1
```

Check readiness with `curl -fsS http://127.0.0.1:8080/health`. Supply a different port by changing both `PORT` and the port mapping. The Python standard library supplies the HTTP server and SQLite. No network access is needed after the build.

Use `POST /_test/reset` to initialize the fleet. Keep test endpoints on a trusted network. The unauthenticated export contains credentials, full request history and responses. Its SHA-256 checksum detects corruption and does not authenticate the sender.

A single writer commits each operation and its retry response together in SQLite WAL mode with full synchronization. The service replays accepted events on startup and uses saved plan responses without running the optimizer again. Import reconstructs responses and refusals before replacing the receiving state. It checks each saved upgrade against the historical fleet, including release availability and maintenance windows. If a plan has unused slots, import also checks whether any remaining upgrade could have closed an exposure.

State in `/srv/data` survives `docker restart exposure-1` or `docker kill exposure-1` followed by `docker start exposure-1`. To retain it across container removal, add `-v exposure-data:/srv/data` to the run options.
