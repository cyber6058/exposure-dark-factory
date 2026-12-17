"""Atomic SQLite event journal, in-memory projection and portable backups."""
import base64
import hashlib
import json
import sqlite3
import threading
import zlib

from . import validation
from .domain import Fleet, conflict, identity
from .versions import parse
from .validation import Fault, check

FORMAT = "exposure-2"
LEGACY = "exposure-1"
EMPTY = dict(teams=[], deployments=[], feed_token=None, scanner_token=None, ops_token=None)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def fingerprint(path, raw):
    return path, hashlib.sha256(raw).digest()


class ScanSet:
    """Immutable scan spelling and order, interned on first use in the journal."""
    def __init__(self, index, packages):
        self.index = index
        self.texts = {identity(x): x["version"] for x in packages}
        self.versions = {pkg: parse(pkg[0], v) for pkg, v in self.texts.items()}
        self.sorted_json = encode([dict(ecosystem=e, package=p, version=v)
                                   for (e, p), v in sorted(self.texts.items())])
        self.digest = hashlib.sha256(encode(packages)).digest()


class SavedReply:
    """Single-flight decoding for compact replies, including cold retries."""
    def __init__(self, response, fleet, scan):
        self.raw, self.fleet, self.scan = response, fleet, scan
        self.lock = threading.Lock()
        self.cached = None

    def wire(self):
        with self.lock:
            if self.cached is None:
                if self.scan is None:
                    plan = self.fleet.expand_plan(json.loads(self.raw)["plan"])
                    self.cached = encode({"plan": plan})
                else:
                    # Insert a validated JSON array in the canonical deployment
                    # response. All other fields are fixed at the original scan.
                    marker = b'"packages":'
                    head, _, tail = self.raw.partition(marker)
                    self.cached = head + marker + self.scan.sorted_json + tail[len(str(self.scan.index)):]
            return self.cached


def execute(fleet, action, target, body, team, recorded_plan=None, legacy=False, scan=None):
    """Use the same domain transitions and response bytes for live and imported requests."""
    try:
        status, answer = fleet.apply(action, target, body, team=team,
                                     recorded_plan=recorded_plan, legacy=legacy, scan=scan)
        if legacy:
            # Regenerate the original wire shape, never rewrite saved retry bytes.
            for name in ("advisory", "release"):
                if name in answer:
                    answer[name].pop("ecosystem")
            if "deployment" in answer:
                for item in answer["deployment"]["packages"]:
                    item.pop("ecosystem")
    except Fault as exc:
        status, answer = exc.response()
    return status, encode(answer)


class Projection:
    def __init__(self, initial):
        self.fleet = Fleet(initial)
        if initial == EMPTY:
            self.fleet.callers.clear()
        self.keys = {}
        self.native = False
        self.scans = []
        self.scan_ids = {}
        # Compress incrementally so exporting never walks the full history.
        self.stream = zlib.compressobj(level=1)
        self.chunks = bytearray()
        self.append(encode(initial))

    def append(self, record):
        self.chunks.extend(self.stream.compress(record + b"\n"))

    def export(self):
        data = self.chunks + self.stream.copy().flush()
        return dict(format=FORMAT, digest=hashlib.sha256(data).hexdigest(),
                    journal=base64.b64encode(data).decode("ascii"))

    def intern(self, packages):
        scan = ScanSet(len(self.scans), packages)
        check(scan.digest not in self.scan_ids)
        self.scans.append(scan)
        self.scan_ids[scan.digest] = scan
        return scan

    def remember(self, caller, key, request, status, response, compact_plan, scan):
        if compact_plan or (scan is not None and status == 200):
            response = SavedReply(response, self.fleet, scan)
        self.keys[caller, key] = request, status, response
        return status, response

    def restore(self, record, validate, source=FORMAT):
        metadata, raw, response = record.split(b"\t")
        header = json.loads(metadata)
        check(type(header) is list)
        legacy = len(header) == 4
        compact_scan = len(header) == 6
        if compact_scan:
            check(header[-1] == "scan")
            role, key, path, status, team = header[:5]
        if legacy:
            check(not self.native)
            role, key, path, status = header
            team = None
        else:
            check(source == FORMAT)
            self.native = True
            if not compact_scan:
                role, key, path, status, team = header
        caller = role, team
        body = json.loads(raw)
        scan = None
        if compact_scan:
            packages = body["packages"]
            if type(packages) is list:
                validation.mutation("scans", body)
                scan = self.intern(packages)
            else:
                validation.fields(body, "day packages")
                validation.integer(body["day"])
                validation.integer(packages)
                scan = self.scans[packages]
            request = path, body["day"], scan.digest
        else:
            request = fingerprint(path, raw)
        if validate:
            # The checksum alone cannot prove that the journal is possible.
            # Replay the original request against the preceding state, including
            # refusals, and compare exact bytes (e.g. true must not equal 1).
            check(type(path) is str and type(status) is int and type(role) is str)
            check(type(key) is str and 1 <= len(key) <= 200)
            check((caller, key) not in self.keys and self.fleet.credentials.get(caller))
            check(metadata == encode(header) and raw == encode(body))
            action, target = validation.resolve(self.fleet, "POST", path, role, team)
            if compact_scan:
                check(action == "scans")
            else:
                validation.mutation(action, body, legacy)
            check(status in (200, 201, 404, 409))
            recorded_plan = None
            if action == "plans":
                recorded_plan = json.loads(response)
                check(type(recorded_plan) is dict)
            check((status, response) == execute(
                self.fleet, action, target, body, team, recorded_plan, legacy, scan))
        elif status < 400:
            # On startup these are already committed, validated rows. Skip
            # generating historical plans and responses during crash recovery.
            action = path.rsplit("/", 1)[1]
            target = path.split("/")[2] if path.count("/") == 3 else None
            self.fleet.apply(action, target, body, replay=True, team=team, scan=scan)
        compact = not legacy and path == "/plans" and status == 201
        self.remember(caller, key, request, status, response, compact, scan)
        self.append(record)


def unpack(document):
    validation.fields(document, "format digest journal")
    check(document["format"] in (FORMAT, LEGACY) and type(document["journal"]) is str)
    try:
        data = base64.b64decode(document["journal"], validate=True)
        check(base64.b64encode(data).decode("ascii") == document["journal"])
        check(hashlib.sha256(data).hexdigest() == document["digest"])
        decoder = zlib.decompressobj()
        # Stream complete records so a large history never needs a second
        # contiguous copy of the uncompressed journal or a fixed size ceiling.
        records, tail = [], b""
        for offset in range(0, len(data), 16384):
            block = tail + decoder.decompress(data[offset:offset + 16384])
            parts = block.split(b"\n")
            tail = parts.pop()
            records.extend(parts)
        check(decoder.eof and not decoder.unused_data and not tail)
        initial = json.loads(records[0])
        check(records[0] == encode(initial))
        if initial != EMPTY:
            validation.reset(initial)
        projection = Projection(initial)
        for i in range(1, len(records)):
            projection.restore(records[i], validate=True, source=document["format"])
        return projection, records
    except (ValueError, TypeError, IndexError, KeyError, RecursionError, zlib.error, Fault):
        raise Fault() from None


class Journal:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, record BLOB)")
        self.state = self.load()

    def load(self):
        rows = self.db.execute("SELECT record FROM events ORDER BY id")
        first = next(rows, None)
        if first is None:
            return Projection(EMPTY)
        projection = Projection(json.loads(first[0]))
        for (record,) in rows:
            projection.restore(record, validate=False)
        return projection

    def replace(self, projection, records):
        with self.db:
            self.db.execute("DELETE FROM events")
            self.db.executemany("INSERT INTO events(record) VALUES (?)", ((r,) for r in records))
        self.state = projection

    def write(self, caller, key, path, action, target, body):
        state = self.state
        prior = state.keys.get((caller, key))
        scan = None
        if action == "scans" and (not prior or len(prior[0]) == 3):
            digest = hashlib.sha256(encode(body["packages"])).digest()
            request = path, body["day"], digest
        else:
            raw = encode(body)
            request = fingerprint(path, raw)
        if prior is not None:
            if request != prior[0]:
                conflict("idempotency_key_reuse")
            return prior[1], prior[2]

        # Readers also hold the lock. No one sees a speculative mutation, and
        # any failed commit rebuilds the projection from the durable log.
        try:
            role, team = caller
            if action == "scans":
                scan = state.scan_ids.get(digest)
                if scan is None:
                    scan = state.intern(body["packages"])
                    raw = encode(body)
                else:
                    raw = encode(dict(day=body["day"], packages=scan.index))
            status, response = execute(state.fleet, action, target, body, team, scan=scan)
            header = encode([role, key, path, status, team] + (["scan"] if scan else []))
            record = b"\t".join((header, raw, response))
            with self.db:
                self.db.execute("INSERT INTO events(record) VALUES (?)", (record,))
            compact = action == "plans" and status == 201
            state.append(record)
            return state.remember(caller, key, request, status, response, compact, scan)
        except Exception:
            self.state = self.load()
            raise
