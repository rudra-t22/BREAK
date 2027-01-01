"""Threat 12: a user's file is stored without a type check or a size limit.

It is a Python check and not a Semgrep rule because the answer is often in another file: a
helper that validates, a zod schema, or the storage bucket's settings in the SQL.

1. find_sinks: find each line that stores a file, or that lets the browser store one ("signed").
2. Flow (_t12_flow.py): read each function from top to bottom. Remember which variables hold an
   upload and which checks protect it. Follow it into helpers.
3. Scan: add the limits that are set elsewhere (_t12_limits.py) and name what is missing.

A helper that stores a file is judged by what its callers checked, or by itself if BREAK finds
no caller. One storing line gives one finding. A stream is reported only if it
comes from Fastify or busboy and neither limit exists. Left out on purpose, so BREAK says nothing
about them: multer that writes to disk itself, file names that the user chooses, type checks that
allow SVG, and files that a helper hands back under an unusual name.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from itertools import islice

from breaksec.checks._harmless import as_question
from breaksec.checks.auth._t01_code import Source, is_code, parse
from breaksec.checks.input import _t12_code as js
from breaksec.checks.input import _t12_limits as limits
from breaksec.checks.input._t12_flow import Flow
from breaksec.checks.input._t12_limits import ELSEWHERE, ENDING, SIZE, TYPE
from breaksec.models import Finding, Label, Repo

# --- What each finding says ---

_CWE = "CWE-434: Unrestricted Upload of File with Dangerous Type"
_CWE_SIZE = "CWE-770: Allocation of Resources Without Limits or Throttling"
_GUIDANCE = (
    "On the server, before reading the file: refuse it if file.size is above your limit, and "
    'allow only the types you need, such as ["image/png", "image/jpeg"]. The browser only '
    "claims a type, so for files that others will see, check the first bytes too. If the browser "
    "sends the file straight to storage, set the limits there. Supabase: file_size_limit and "
    "allowed_mime_types on the bucket. Vercel Blob: allowedContentTypes and maximumSizeInBytes. "
    "S3: sign a content-length-range and a fixed Content-Type. You can ignore this if you set "
    "both limits on the bucket in a dashboard, which BREAK can't see."
)
_STORES_IT = "This stores a user's file, or lets the browser store one, "
_BAD_TYPE = "Users can upload a web page or a program and send others the link. "
_HUGE = "A few huge files can fill the storage, run up the bill or crash the server. "
# The most serious one comes first.
_MESSAGES = {
    "upload-unchecked": f"{_STORES_IT}with no type check and no size limit. {_BAD_TYPE}{_HUGE}"
    "(Checks in the browser can be skipped, and BREAK only sees bucket limits in SQL.)",
    "upload-no-type-check": f"{_STORES_IT}without checking its type. {_BAD_TYPE}"
    "(In cloud storage, the end of the name is not enough: the user chooses the type too.)",
    "upload-no-size-limit": f"{_STORES_IT}without a size limit of your own. {_HUGE}",
    "upload-checked-elsewhere": "Code that BREAK can't read seems to check this upload: a "
    "function, a library's setup or createBucket(). It may not limit both type and size.",
    "upload-from-browser": "This page sends the file from the browser straight to storage. Anyone "
    "can skip the checks in browser code, so only limits on the storage bucket itself count.",
    "upload-not-followed": "This function is too long for BREAK to follow a file through it. Check "
    "by hand that the type and the size are limited before the file is stored.",
}

_SEEN = (
    "BREAK saw a comparison with a type or a size in this function, so this may be fine. Check "
    "that it looks at every file that is stored, and that one wrong file is enough to stop."
)
# What can be a check: TYPES.includes(file.type), pattern.exec(String(image)), file.size > MAX
_ASKS = {
    TYPE: re.compile(
        r"(?i)\.(?:includes|has|test|exec)\(\s?(?:String\()?[\w.]{0,60}(?:type|mime|image|file)"
    ),
    SIZE: re.compile(r"(?:\.size|\.byteLength|String\([\w.]{1,60}\)\.length)\s?[<>]"),
}
_MISSING = {
    "upload-unchecked": {TYPE, SIZE},
    "upload-no-type-check": {TYPE},
    "upload-no-size-limit": {SIZE},
}

# --- The places that store a file ---


@dataclass(frozen=True)
class Sink:
    """One call that stores a file, or that signs an upload."""

    kind: str  # supabase, cloud, cloudinary, disk, stream, signed or "signed bucket"
    at: int  # where the finding points
    opener: int  # the "(" of the call
    data: str = ""  # the file
    receiver: str = ""  # what stands before the call: supabase.storage.from("avatars").


_STORES = re.compile(
    r"(?<![\w$])(put|upload|update|upload_stream|PutObjectCommand|Upload|writeFile|writeFileSync"
    r"|copyFile|copyFileSync|createWriteStream|rename|renameSync|createSignedUploadUrl|createPresignedPost"
    r"|handleUpload)\s{0,9}(\()"
)
# Forms and JSON also hold ordinary text. Cloudinary takes "data:image/png;base64,..." text, and
# on a disk, a field of a form is a file only once its bytes are read.
_NOT_A_FILE = {"cloudinary": (), "disk": ("text", "form", "field")}


@lru_cache(maxsize=500)
def find_sinks(source: Source) -> list[Sink]:
    sinks = (_sink(source, match) for match in _STORES.finditer(source.bare))
    return list(islice(filter(None, sinks), 200))  # more findings than anyone reads


def _sink(source: Source, match: re.Match[str]) -> Sink | None:
    name, opener = match[1], match.start(2)
    at = js.chain_start(source, match.start())
    receiver = source.code[at : match.start()]
    first, second = [*js.arguments(source, opener), "", ""][:2]
    if not first:
        return None
    if name == "createSignedUploadUrl":
        return Sink("signed bucket", at, opener, receiver=receiver)
    signs = {
        "createPresignedPost": True,
        "handleUpload": "onBeforeGenerateToken" in first,  # not the app's own handleUpload()
        "PutObjectCommand": "getSignedUrl" in source.code and "Body" not in first,
    }
    if signs.get(name):
        return Sink("signed", at, opener)
    if name in ("PutObjectCommand", "Upload"):
        return Sink("cloud", at, opener, first[max(0, first.find("Body")) :])
    if "uploader" in receiver:  # cloudinary.uploader.upload(file)
        if name == "upload_stream":  # the bytes come later: stream.end(buffer)
            end = re.compile(r"\.end(\()").search(source.bare, opener, opener + 1500)
            first = "".join(js.arguments(source, end.start(1))[:1]) if end else ""
        return Sink("cloudinary", at, opener, first)
    # `links.update(formData.id, ...)` saves a link. Only a storage bucket's update() is a file's.
    if name == "upload" and receiver or name == "update" and "storage" in receiver:
        return Sink("supabase", at, opener, second, receiver=receiver)
    if name == "put" and not receiver:  # Vercel Blob
        return Sink("cloud", at, opener, second)
    if name == "createWriteStream":
        return _stream(source, at, opener)
    if name.startswith("writeFile"):
        return Sink("disk", at, opener, second)
    if name.startswith(("copyFile", "rename")):  # formidable's temporary file
        return Sink("disk", at, opener, first)
    return None


# pipeline(file.file, createWriteStream(path)) and file.pipe(createWriteStream(path))
_PIPES = re.compile(r"\b(?:pipeline|pump|pipe)(\()")
_COUNTS = re.compile(r"\.on\(\s{0,9}[\"'](?:data|limit)[\"']|\btruncated\b")
_SAVED_AS = re.compile(r"\b(?:const|let)\s{1,9}(\w{1,60})\s?=\s{0,99}\Z")


def _stream(source: Source, start: int, opener: int) -> Sink | None:
    """What is written to this createWriteStream()?"""
    saved = _SAVED_AS.search(source.bare, max(0, start - 100), start)
    # const out = createWriteStream(path); file.pipe(out)
    place = (
        re.compile(rf"\b{saved[1]}\b").search(source.bare, opener, opener + 2000) if saved else None
    )
    if saved and not place:
        return None
    position = place.start() if place else start
    for call in _PIPES.finditer(source.bare, max(0, position - 300), position):
        if source.pairs.get(call.start(1), 0) > position:
            at = js.chain_start(source, call.start())
            first = js.arguments(source, call.start(1))
            if len(first) > 2 or _COUNTS.search(source.code):
                return None  # something in between can count the bytes
            is_method = "pipe(" in call[0] and at < call.start()
            data = (
                source.code[at : call.start()].rstrip(". \n") if is_method else "".join(first[:1])
            )
            return Sink("stream", at, opener, data)
    return None


# --- What is missing ---


class Scan:
    """The whole repo: what all functions share, and what was found."""

    def __init__(self, repo: Repo) -> None:
        self.repo = repo
        self.buckets = limits.bucket_limits(repo)
        self.multipart = limits.multipart_limits(repo)
        # BREAK doesn't read the limits that createBucket() sets, so it can't be certain then.
        in_code = any("allowedMimeTypes" in text for text in repo.files.values())
        self.other_buckets = {ELSEWHERE} if in_code else set()
        self.helpers: dict = {}  # what the helpers that were already read check
        self.find_sinks = find_sinks
        # Storing line -> [(what is missing, or ""; was the function read with its caller's file?)]
        self.results: dict[tuple[str, Sink], list[tuple[str, bool]]] = {}
        # Storing lines with something before them that can be the check that seems to be missing
        self.questions: set[tuple[str, Sink]] = set()

    def store(self, flow: Flow, sink: Sink) -> None:
        """Flow calls this when it reaches a line that stores a file."""
        value = flow.value(sink.data)
        flags, bucket = set(), set()
        if sink.kind in ("supabase", "signed bucket"):
            bucket = limits.limits_of(self.buckets, flow.source.code, sink.receiver)
            bucket = bucket | self.other_buckets
        if sink.kind == "signed":
            flags = limits.signed_limits(self.repo, flow.path, sink.opener, flow.all_flags(sink.at))
        elif sink.kind != "signed bucket":
            if not value or value.part or value.kind in _NOT_A_FILE.get(sink.kind, ("text",)):
                return
            flags = value.flags(sink.at)
        rule = _name_missing(flags | bucket, sink.kind == "disk")
        if sink.kind == "stream" and (value.kind != "library" or rule != "upload-unchecked"):
            return
        if not rule and sink.kind == "supabase" and flow.source.is_client:
            rule = "" if {SIZE, TYPE} <= bucket else "upload-from-browser"
        # A server action can also be called without the code that calls it in this repo.
        result = (rule, flow.depth > 0 or flow.is_action)
        self.results.setdefault((flow.path, sink), []).append(result)
        before = (flow.source.bare, max(flow.piece.start, sink.at - 20_000), sink.at)
        if rule in _MISSING and all(_ASKS[flag].search(*before) for flag in _MISSING[rule]):
            self.questions.add((flow.path, sink))

    def findings(self) -> list[Finding]:
        found: dict[tuple[str, int], Finding] = {}
        for (path, sink), results in self.results.items():
            # What the callers checked says more than the helper by itself.
            rules = [rule for rule, called in results if called] or [rule for rule, _ in results]
            rule = next((rule for rule in _MESSAGES if rule in rules), None)
            if not rule:
                continue
            line = parse(self.repo.files[path]).line(sink.at)
            unsure = rule in (
                "upload-checked-elsewhere",
                "upload-from-browser",
                "upload-not-followed",
            )
            finding = Finding(
                rule_id=f"breaksec.t12.{rule}",
                path=path,
                line=line,
                message=_MESSAGES[rule],
                guidance=_GUIDANCE,
                label=Label.MANUAL_CHECK if unsure else Label.DETECT_ONLY,
                cwe=_CWE_SIZE if rule == "upload-no-size-limit" else _CWE,
                owasp="A06:2025 Insecure Design",
            )
            asked = (path, sink) in self.questions
            found[path, line] = as_question(finding, _SEEN) if asked else finding
        return list(found.values())


def _name_missing(flags: set[str] | frozenset[str], disk: bool) -> str:
    # On a disk, the ending decides how the file is served. In the cloud, the type does.
    typed = TYPE in flags or (disk and ENDING in flags)
    if SIZE in flags and typed:
        return ""
    if ELSEWHERE in flags:
        return "upload-checked-elsewhere"
    if SIZE in flags:
        return "upload-no-type-check"
    return "upload-no-size-limit" if typed else "upload-unchecked"


def check(repo: Repo) -> list[Finding]:
    scan = Scan(repo)
    for path, text in repo.files.items():
        if is_code(path) and re.search(r"(?i)file|formData|blob|upload|image|base64|signed", text):
            for piece in parse(text).pieces:
                Flow(scan, path, piece).run()
    return scan.findings()
