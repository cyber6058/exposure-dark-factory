"""Ordering keys for the four ecosystems. Keep display text outside these keys."""
import re
from functools import lru_cache

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
_NUMBER = re.compile(r"0|[1-9][0-9]{0,8}")
_IDENTIFIER = re.compile(r"[A-Za-z0-9-]+")
_SUFFIX = re.compile(r"(\.dev|a|b|rc|\.post)([0-9]+)\Z")
_SUFFIX_ORDER = (".dev", "a", "b", "rc", "", ".post")
_PART = re.compile(r"[0-9A-Za-z.+~]+")
_PUNCT = {"~": -1, ".": 128, "+": 129}


def _number(value):
    if not _NUMBER.fullmatch(value):
        raise ValueError("invalid number")
    return int(value)


def _release(text, low, high):
    parts = text.split(".")
    if not low <= len(parts) <= high:
        raise ValueError("invalid component count")
    return tuple(map(_number, parts))


def _identifiers(text):
    parts = text.split(".")
    if not all(map(_IDENTIFIER.fullmatch, parts)):
        raise ValueError("invalid identifier")
    return parts


def _wren(text):
    base, build, metadata = text.partition("+")
    if build:
        _identifiers(metadata)
    core, dash, pre = base.partition("-")
    ids = _identifiers(pre) if dash else ()
    # Numeric identifiers sort after text. A final release beats all previews.
    return _release(core, 3, 3), not dash, tuple(
        (1, _number(i)) if i.isdigit() else (0, i) for i in ids)


def _epoch(text, separator):
    prefix, sep, rest = text.partition(separator)
    return (_number(prefix), rest) if sep else (0, text)


def _heron(text):
    epoch, release = _epoch(text, "!")
    suffix = _SUFFIX.search(release)
    kind, serial = "", 0
    if suffix:
        kind, serial = suffix[1], _number(suffix[2])
        release = release[:suffix.start()]
    core = _release(release, 1, 5)
    return epoch, core + (0,) * (5 - len(core)), _SUFFIX_ORDER.index(kind), serial


def _part(text):
    if not _PART.fullmatch(text):
        raise ValueError("invalid crane part")
    result = []
    pos = 0
    # Terminate every character run explicitly. A trailing tilde must beat
    # the end of a run, including a run beyond the end of the shorter part.
    while pos < len(text):
        start = pos
        while pos < len(text) and not text[pos].isdigit():
            pos += 1
        letters = tuple(_PUNCT.get(c, ord(c)) for c in text[start:pos])
        start = pos
        while pos < len(text) and text[pos].isdigit():
            pos += 1
        if pos - start > 9:
            raise ValueError("digit run too long")
        result.append((letters + (0,), int(text[start:pos] or "0")))
    result.append(((0,), 0))
    return tuple(result)


def parse(ecosystem, text):
    """Return a comparable, hashable key, or raise ValueError."""
    if (ecosystem not in ECOSYSTEMS or not isinstance(text, str)
            or not 1 <= len(text) <= 64 or not text.isascii()):
        raise ValueError("invalid ecosystem or version")
    return _key(ecosystem, text)


@lru_cache(maxsize=16384)
def _key(ecosystem, text):
    if ecosystem == "plain":
        return _release(text, 3, 3)
    if ecosystem == "wren":
        return _wren(text)
    if ecosystem == "heron":
        return _heron(text)
    epoch, rest = _epoch(text, ":")
    upstream, sep, revision = rest.partition("-")
    if not upstream[:1].isdigit():
        raise ValueError("upstream must start with a digit")
    return epoch, _part(upstream), _part(revision if sep else "0")
