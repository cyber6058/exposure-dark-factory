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

FORMAT = "exposure-4"
THIRD = "exposure-3"
PREVIOUS = "exposure-2"
# This boundary is a separate journal row. Replay derives the floor from
# successful requests in the immutable prefix, never a caller-supplied day.
LEGACY = "exposure-1"
MIGRATION = {b"@" + f.encode("ascii"): f for f in (LEGACY, PREVIOUS, THIRD)}
EMPTY = dict(teams=[], deployments=[], feed_token=None, scanner_token=None, ops_token=None)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def fingerprint(path, raw):
    return path, hashlib.sha256(raw).digest()


class ScanItem:
    """An exact wire spelling. Absent ecosystem and explicit plain stay distinct."""
    __slots__ = ("index", "pkg", "text", "version", "wire")

    def __init__(self, index, item):
        self.index = index
        self.pkg = identity(item)
        self.text = item["version"]
        self.version = parse(self.pkg[0], self.text)
        self.wire = encode(dict(item, ecosystem=self.pkg[0]))


class ScanSet:
    """Intern individual entries as well as complete ordered reports."""
    __slots__ = ("index", "items", "texts", "versions")

    def __init__(self, index, items):
        self.index = index
        self.items = items
        self.texts = {item.pkg: item.text for item in items}
        check(len(self.texts) == len(items))
        self.versions = {item.pkg: item.version for item in items}

    def packages_json(self):
        ordered = sorted(self.items, key=lambda item: item.pkg)
        return b"[" + b",".join(item.wire for item in ordered) + b"]"


class SavedReply:
    """Single-flight decoding for compact replies, including cold retries."""
    def __init__(self, response, fleet, scan):
        self.raw, self.fleet, self.scan = response, fleet, scan
        self.lock = threading.Lock()
        self.cached = None

    def wire(self):
        if self.cached is not None:
            return self.cached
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
                    self.cached = head + marker + self.scan.packages_json() + tail[len(str(self.scan.index)):]
            return self.cached


def execute(fleet, action, target, body, team, recorded_plan=None, legacy=False, scan=None,
            source=FORMAT):
    """Use the same domain transitions and response bytes for live and imported requests."""
    try:
        status, answer = fleet.apply(action, target, body, team=team,
                                     recorded_plan=recorded_plan, legacy=legacy, scan=scan,
                                     old=source != FORMAT)
        if source != FORMAT and "advisory" in answer:
            answer["advisory"].pop("amended_day")
            answer["advisory"].pop("withdrawn_day")
        if (legacy or source == PREVIOUS) and "release" in answer:
            answer["release"].pop("requires")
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
        self.migrated = False
        self.entries = []
        self.entry_ids = {}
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

    @staticmethod
    def item_key(item):
        return item.get("ecosystem"), item["package"], item["version"]

    def intern(self, packages, restoring=False, old_format=False):
        """First occurrence defines an entry. Later records may use its ordinal."""
        items, packed = [], []
        for value in packages:
            if type(value) is int:
                check(restoring and not old_format and value >= 0)
                item = self.entries[value]
            else:
                if restoring:
                    validation.fields(value, "package version", "ecosystem")
                    eco, _ = validation.package(value)
                    validation.version(eco, value["version"])
                key = self.item_key(value)
                item = self.entry_ids.get(key)
                if item is None:
                    item = ScanItem(len(self.entries), value)
                    self.entry_ids[key] = item
                    self.entries.append(item)
                    packed.append(value)
                else:
                    check(not restoring or old_format)
                    packed.append(item.index)
            items.append(item)
        items = tuple(items)
        scan = self.scan_ids.get(items)
        if scan is not None:
            check(not restoring)
            return scan, scan.index
        scan = ScanSet(len(self.scans), items)
        self.scans.append(scan)
        self.scan_ids[items] = scan
        return scan, packed

    def remember(self, caller, key, request, status, response, compact_plan, scan):
        if scan is not None and status == 200:
            # A late report can acknowledge a newer scan. The request still
            # fingerprints the incoming report, the reply expands its own ref.
            ref = self.fleet.latest_ref[request[0].split("/")[2]]
            if ref is not None:
                response = SavedReply(response, self.fleet, self.scans[ref])
        elif compact_plan:
            response = SavedReply(response, self.fleet, scan)
        self.keys[caller, key] = request, status, response
        return status, response

    def restore(self, record, validate, source=FORMAT):
        if record in MIGRATION:
            self.migrated = True
            if MIGRATION[record] == PREVIOUS:
                self.fleet.history.floor = self.fleet.day
            if MIGRATION[record] in (PREVIOUS, THIRD):
                self.fleet.history.import_day = self.fleet.day
            self.append(record)
            return
        metadata, raw, response = record.split(b"\t")
        header = json.loads(metadata)
        check(type(header) is list)
        legacy = len(header) == 4
        compact_scan = len(header) == 6
        if compact_scan:
            check(header[-1] in ("scan", "items"))
            role, key, path, status, team = header[:5]
        if legacy:
            check(not self.native and not self.migrated and (not validate or source == LEGACY))
            role, key, path, status = header
            team = None
        else:
            check(source != LEGACY)
            self.native = True
            if not compact_scan:
                role, key, path, status, team = header
        caller = role, team
        body = json.loads(raw)
        scan = None
        if compact_scan:
            validation.fields(body, "day packages")
            validation.integer(body["day"])
            packages = body["packages"]
            if type(packages) is list:
                scan, _ = self.intern(packages, restoring=True, old_format=header[-1] == "scan")
            else:
                validation.integer(packages)
                scan = self.scans[packages]
            request = path, body["day"], scan.index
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
                validation.mutation(action, body, legacy, source == PREVIOUS,
                                    advisory=self.fleet.advisories.get(target), old=source != FORMAT)
            check(status in (200, 201, 404, 409))
            recorded_plan = None
            if action == "plans":
                recorded_plan = json.loads(response)
                check(type(recorded_plan) is dict)
            check((status, response) == execute(
                self.fleet, action, target, body, team, recorded_plan, legacy, scan, source))
        elif status < 400:
            # On startup these are already committed, validated rows. Skip
            # generating historical plans and responses during crash recovery.
            action = path.rsplit("/", 1)[1]
            target = path.split("/")[2] if path.count("/") == 3 else None
            plan = json.loads(response) if action == "plans" else None
            self.fleet.apply(action, target, body, replay=True, team=team, scan=scan,
                             recorded_plan=plan, legacy=legacy)
        compact = not legacy and path == "/plans" and status == 201
        self.remember(caller, key, request, status, response, compact, scan)
        self.append(record)


def unpack(document):
    validation.fields(document, "format digest journal")
    check(document["format"] in (FORMAT, THIRD, PREVIOUS, LEGACY) and type(document["journal"]) is str)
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
        source = document["format"]
        if source != FORMAT:
            records.append(b"@" + source.encode("ascii"))
        chain = [MIGRATION[row] for row in records if row in MIGRATION] + [FORMAT]
        check(chain == sorted(set(chain)))
        sources = iter(chain)
        source = next(sources)
        for i in range(1, len(records)):
            projection.restore(records[i], validate=True, source=source)
            if records[i] in MIGRATION:
                source = next(sources)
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
        if action == "scans" and prior and len(prior[0]) == 3:
            items = tuple(state.entry_ids.get(state.item_key(x)) for x in body["packages"])
            scan = state.scan_ids.get(items)
            if scan is None:
                conflict("idempotency_key_reuse")
            request = path, body["day"], scan.index
        elif action != "scans" or prior:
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
                scan, packed = state.intern(body["packages"])
                raw = encode(dict(day=body["day"], packages=packed))
                request = path, body["day"], scan.index
            status, response = execute(state.fleet, action, target, body, team, scan=scan)
            header = encode([role, key, path, status, team] + (["items"] if scan else []))
            record = b"\t".join((header, raw, response))
            with self.db:
                self.db.execute("INSERT INTO events(record) VALUES (?)", (record,))
            compact = action == "plans" and status == 201
            state.append(record)
            return state.remember(caller, key, request, status, response, compact, scan)
        except Exception:
            self.state = self.load()
            raise
