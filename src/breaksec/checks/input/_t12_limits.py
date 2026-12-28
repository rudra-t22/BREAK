"""Limits that are not an `if` next to the upload: bucket settings, options and schemas."""

from __future__ import annotations

import re

from breaksec.checks.auth._t01_code import find_declaration, parse
from breaksec.models import Repo

# What can protect an upload.
SIZE, TYPE = "size", "type"
ENDING = "name"  # only the end of the file's name was checked
ELSEWHERE = "elsewhere"  # code that BREAK can't read checked something

_BUCKET_INSERT = re.compile(
    r"insert\s+into\s+\"?storage\"?\.\"?buckets\"?\s*\(([^()]{1,300})\)\s*values\s*([^;]{1,4000})",
    re.I,
)
_BUCKET_UPDATE = re.compile(
    r"update\s+\"?storage\"?\.\"?buckets\"?\s+set\s+([^;]{1,600}?)\bwhere\b([^;]{1,300})", re.I
)
_COLUMNS = {"file_size_limit": SIZE, "allowed_mime_types": TYPE}

# How a size limit and a type limit are written in...
_WRITTEN = {
    "schema": (  # .refine((f) => f.size < MAX), z.file().max(5), fileSize: z.number().max(5)
        r"\.size\b[^,\n]{0,40}?<|>=?\s{0,9}\w{0,40}\.size\b|\.file\(\)[\s\S]{0,200}?\.max\("
        r"|(?:[sS]ize|[lL]ength)\s{0,9}:\s{0,9}z[\s\S]{0,80}?\.max\(",
        r"\.type\b|\.mime\(|(?:[tT]ype|mime)\s{0,9}:\s{0,9}z\s{0,9}\.(?:enum|literal)\(",
    ),
    "library": (
        r"\b(?:fileSize|maxFileSize|maxTotalFileSize)\b(?!\s{0,9}:\s{0,9}[\w.?]{1,60}\.size\b)",
        r"\bfileFilter\b|\bfilter\s{0,9}:",
    ),
    "signature": (
        r"maximumSizeInBytes|content-length-range|ContentLength:\s{0,9}\d",
        r"allowedContentTypes|Content-?Type[\"']?\s{0,9}[:,]\s{0,9}[\"']",
    ),
}


def written_limits(place: str, text: str) -> frozenset[str]:
    """Which limits this text of a schema, a library's options or a signature contains."""
    size, kind = _WRITTEN[place]
    found = {SIZE: re.search(size, text), TYPE: re.search(kind, text)}
    return frozenset(flag for flag in found if found[flag])


def library_limits(code: str) -> frozenset[str]:
    """The limits of multer or formidable, if this file sets it up."""
    set_up_here = re.search(r"\b(?:multer|formidable|IncomingForm)\s{0,9}\(", code)
    return written_limits("library", code) if set_up_here else frozenset({ELSEWHERE})


def multipart_limits(repo: Repo) -> frozenset[str]:
    """Fastify: register(multipart, { limits: { fileSize } }), often in another file."""
    found: frozenset[str] = frozenset()
    for text in repo.files.values():
        if "multipart" in text and "fileSize" in text:
            found |= written_limits("library", text)
    return found


def bucket_limits(repo: Repo) -> dict[str, set[str]]:
    """Supabase bucket -> which of the two limits the SQL files give it."""
    buckets: dict[str, set[str]] = {}
    for path in sorted(repo.files):
        if not path.lower().endswith(".sql"):
            continue
        sql = re.sub(r"--[^\n]{0,500}|/\*.*?\*/", "", repo.files[path], flags=re.S)
        for insert in _BUCKET_INSERT.finditer(sql):
            flags = {flag for column, flag in _COLUMNS.items() if column in insert[1].lower()}
            # Each row starts with the id: ('avatars', 'avatars', true, 5242880, '{image/png}')
            for name, rest in re.findall(r"\(\s*'([^']{1,100})'([^;(]{0,500})", insert[2]):
                buckets[name] = set() if re.search(r"\bnull\b", rest, re.I) else set(flags)
        for update in _BUCKET_UPDATE.finditer(sql):
            columns = re.findall(r"\b(\w+)\s*=\s*+(?!null)", update[1].lower())
            for name in re.findall(r"'([^']{1,100})'", update[2]):
                flags = {flag for column, flag in _COLUMNS.items() if column in columns}
                buckets[name] = buckets.get(name, set()) | flags
    return buckets


def limits_of(buckets: dict[str, set[str]], code: str, receiver: str) -> set[str]:
    """The limits of the bucket in `supabase.storage.from("avatars")`."""
    name = re.search(r"\.from\(\s{0,9}([\"'`]?)([\w.-]{1,60})", receiver)
    if name and not name[1]:  # .from(BUCKET)
        name = re.search(
            rf"\b{re.escape(name[2])}\s{{0,9}}=\s{{0,9}}([\"'`])([\w.-]{{1,60}})", code
        )
    if name:
        return buckets.get(name[2], set())
    # A name that BREAK can't read is only safe if every bucket has the limit.
    return set.intersection(*buckets.values()) if buckets else set()


def with_constants(repo: Repo, path: str, text: str, depth: int = 2) -> str:
    """Options or a schema, plus the declarations of the names in it: `limits: LIMITS`."""
    names = re.findall(r"(?:(?<![\w$.])|\.\.\.)([A-Za-z_$][\w$]{1,40})(?![\w$]|\s{0,9}:)", text)
    for name in list(dict.fromkeys(names))[:20] if depth else []:
        found = find_declaration(repo, path, name)
        if found and found[1].end - found[1].start < 2000 and len(text) < 8000:
            declaration = parse(repo.files[found[0]]).code[found[1].start : found[1].end]
            text += "\n" + with_constants(repo, found[0], declaration, depth - 1)
    return text


def signed_limits(repo: Repo, path: str, opener: int, checked: set[str]) -> frozenset[str]:
    """What a signed upload enforces. `checked`: what the code checked before it signed."""
    source = parse(repo.files[path])
    options = source.code[opener : source.pairs.get(opener, opener)]
    options = with_constants(repo, path, options)
    # A size or type that the code checked counts only if it is part of the signature.
    signed = {ELSEWHERE}
    signed |= {SIZE} if "ContentLength" in options else set()
    signed |= {TYPE} if re.search(r"Content-?Type", options) else set()
    return written_limits("signature", options) | (signed & checked)
