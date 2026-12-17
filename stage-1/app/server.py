"""Threaded HTTP transport. Request I/O stays outside the state lock."""
import os
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote

from . import validation
from .domain import missing
from .storage import Journal, Projection, encode, unpack
from .validation import Fault, check, decode

ROUTES = {
    ("POST", "/releases"): ("releases", ("feed",)),
    ("POST", "/advisories"): ("advisories", ("feed",)),
    ("POST", "/advisories/*/exploited"): ("exploited", ("feed",)),
    ("POST", "/deployments/*/scans"): ("scans", ("scanner",)),
    ("POST", "/deployments/*/changes"): ("changes", ("ops",)),
    ("POST", "/tokens"): ("tokens", ("ops",)),
    ("POST", "/plans"): ("plans", ("ops",)),
    ("GET", "/advisories/*"): ("advisory", ("ops",)),
    ("GET", "/deployments/*"): ("deployment", ("ops", "team")),
    ("GET", "/exposures"): ("exposures", ("ops", "team")),
    ("GET", "/summary"): ("summary", ("ops",)),
}


def protected(store, method, path, query, headers, raw):
    fleet = store.state.fleet
    auth = headers.get_all("Authorization", [])
    scheme, _, token = auth[0].partition(" ") if len(auth) == 1 else ("", "", "")
    caller = fleet.callers.get(token)
    if scheme.lower() != "bearer" or caller is None:
        raise Fault(401, "unauthenticated")
    role, team = caller
    parts = path.split("/")
    target = None
    if len(parts) >= 3 and parts[1] in ("deployments", "advisories"):
        target, parts[2] = parts[2], "*"
    route = ROUTES.get((method, "/".join(parts)))
    if route is None:
        missing()
    action, allowed = route
    if role not in allowed:
        raise Fault(403, "forbidden")
    if target is not None:
        if parts[1] == "deployments":
            fleet.require_deployment(target, team)
        elif target not in fleet.advisories:
            missing()
    if method == "POST":
        keys = headers.get_all("Idempotency-Key", [])
        check(len(keys) == 1 and 1 <= len(keys[0]) <= 200)
        body = decode(raw)
        validation.mutation(action, body)
        return store.write(role, keys[0], path, action, target, body)
    if raw:
        validation.fields(decode(raw), "")
    if action == "exposures":
        params = parse_qs(query, keep_blank_values=True)
        did = params.get("deployment_id", [None])[0]
        if did is not None:
            fleet.require_deployment(did, team)
        result = fleet.exposures(team, did, *validation.page(params))
    elif action == "deployment":
        result = fleet.deployment(target)
    elif action == "advisory":
        result = fleet.advisory(target)
    else:
        result = fleet.summary()
    return 200, encode(result)


def dispatch(store, method, url, headers, raw):
    path, _, query = url.partition("?")
    path = unquote(path)
    if method == "GET" and path == "/health":
        return 200, b'{"status":"ok"}'
    if method == "POST" and path in ("/_test/reset", "/_test/import"):
        body = decode(raw)
        if path == "/_test/reset":
            validation.reset(body)
            projection, records = Projection(body), [encode(body)]
        else:
            projection, records = unpack(body)
        with store.lock:
            store.replace(projection, records)
        return 204, b""
    with store.lock:
        if method == "GET" and path == "/_test/export":
            return 200, encode(store.state.export())
        return protected(store, method, path, query, headers, raw)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    timeout = 15

    def log_message(self, *args):
        pass

    def read_body(self):
        lengths = self.headers.get_all("Content-Length", [])
        transfer = self.headers.get("Transfer-Encoding", "").lower()
        try:
            if transfer:
                if lengths or transfer != "chunked":
                    raise ValueError()
                raw = bytearray()
                while True:
                    size = int(self.rfile.readline(8192).split(b";", 1)[0], 16)
                    if size < 0:
                        raise ValueError()
                    if size == 0:
                        while self.rfile.readline(8192) not in (b"\r\n", b""):
                            pass
                        return bytes(raw)
                    raw.extend(self.rfile.read(size))
                    if self.rfile.read(2) != b"\r\n":
                        raise ValueError()
            if len(lengths) > 1 or lengths and not lengths[0].isdigit():
                raise ValueError()
            return self.rfile.read(int(lengths[0])) if lengths else b""
        except (ValueError, OverflowError):
            self.close_connection = True
            return b"!"

    def serve(self):
        try:
            status, payload = dispatch(self.server.store, self.command, self.path,
                                       self.headers, self.read_body())
        except Fault as exc:
            status, result = exc.response()
            payload = encode(result)
        except Exception:
            traceback.print_exc()
            status = 500
            payload = encode({"error": {"code": "internal_error", "message": "Request failed"}})
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    do_GET = do_POST = serve


class Server(ThreadingHTTPServer):
    request_queue_size = 128


if __name__ == "__main__":
    # The API defines no upper bound on a day.
    sys.set_int_max_str_digits(0)
    directory = Path(os.getenv("DATA_DIR", "data"))
    directory.mkdir(exist_ok=True, parents=True)
    journal = Journal(directory / "fleet.sqlite3")
    with Server(("0.0.0.0", int(os.getenv("PORT", "8080"))), Handler) as http:
        http.store = journal
        http.serve_forever()
