"""Atomic SQLite event journal, in-memory projection and portable backups."""
import base64
import hashlib
import json
import sqlite3
import threading
import zlib

from . import validation
from .domain import Fleet, conflict
from .validation import Fault, check

FORMAT = "exposure-2"
LEGACY = "exposure-1"
EMPTY = dict(teams=[], deployments=[], feed_token=None, scanner_token=None, ops_token=None)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def fingerprint(path, raw):
    return path, hashlib.sha256(raw).digest()


def execute(fleet, action, target, body, team, recorded_plan=None, legacy=False):
    """Use the same domain transitions and response bytes for live and imported requests."""
    try:
        status, answer = fleet.apply(action, target, body, team=team,
                                     recorded_plan=recorded_plan, legacy=legacy)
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

    def reply(self, status, response, compact):
        if compact:
            response = encode({"plan": self.fleet.expand_plan(json.loads(response)["plan"])})
        return status, response

    def restore(self, record, validate, source=FORMAT):
        metadata, raw, response = record.split(b"\t")
        header = json.loads(metadata)
        check(type(header) is list)
        legacy = len(header) == 4
        if legacy:
            check(not self.native)
            role, key, path, status = header
            team = None
        else:
            check(source == FORMAT)
            self.native = True
            role, key, path, status, team = header
        caller = role, team
        body = json.loads(raw)
        if validate:
            # The checksum alone cannot prove that the journal is possible.
            # Replay the original request against the preceding state, including
            # refusals, and compare exact bytes (e.g. true must not equal 1).
            check(type(path) is str and type(status) is int and type(role) is str)
            check(type(key) is str and 1 <= len(key) <= 200)
            check((caller, key) not in self.keys and self.fleet.credentials.get(caller))
            check(metadata == encode(header) and raw == encode(body))
            action, target = validation.resolve(self.fleet, "POST", path, role, team)
            validation.mutation(action, body, legacy)
            check(status in (200, 201, 404, 409))
            recorded_plan = None
            if action == "plans":
                recorded_plan = json.loads(response)
                check(type(recorded_plan) is dict)
            check((status, response) == execute(
                self.fleet, action, target, body, team, recorded_plan, legacy))
        elif status < 400:
            # On startup these are already committed, validated rows. Skip
            # generating historical plans and responses during crash recovery.
            action = path.rsplit("/", 1)[1]
            target = path.split("/")[2] if path.count("/") == 3 else None
            self.fleet.apply(action, target, body, replay=True, team=team)
        compact = not legacy and path == "/plans" and status == 201
        self.keys[caller, key] = fingerprint(path, raw), status, response, compact
        self.append(record)


def unpack(document):
    validation.fields(document, "format digest journal")
    check(document["format"] in (FORMAT, LEGACY) and type(document["journal"]) is str)
    try:
        data = base64.b64decode(document["journal"], validate=True)
        check(base64.b64encode(data).decode("ascii") == document["journal"])
        check(hashlib.sha256(data).hexdigest() == document["digest"])
        decoder = zlib.decompressobj()
        raw = decoder.decompress(data, 512 * 1024 * 1024)
        check(decoder.eof and not decoder.unused_data and raw.endswith(b"\n"))
        records = raw.split(b"\n")
        records.pop()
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
        raw = encode(body)
        identity = fingerprint(path, raw)
        state = self.state
        prior = state.keys.get((caller, key))
        if prior is not None:
            if identity != prior[0]:
                conflict("idempotency_key_reuse")
            return state.reply(*prior[1:])

        # Readers also hold the lock. No one sees a speculative mutation, and
        # any failed commit rebuilds the projection from the durable log.
        try:
            role, team = caller
            status, response = execute(state.fleet, action, target, body, team)
            header = encode([role, key, path, status, team])
            record = b"\t".join((header, raw, response))
            with self.db:
                self.db.execute("INSERT INTO events(record) VALUES (?)", (record,))
            compact = action == "plans" and status == 201
            state.keys[caller, key] = identity, status, response, compact
            state.append(record)
            return state.reply(status, response, compact)
        except Exception:
            self.state = self.load()
            raise
