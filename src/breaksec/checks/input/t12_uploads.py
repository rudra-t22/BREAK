"""Threat 12: a user's file is stored without a type check or a size limit.

It is a Python check and not a Semgrep rule because the answer is often in another file: a
helper that validates, a storage bucket in the SQL, a multer set up in lib/, or the server
code that hands the browser a signed upload link.

1. Find every line that stores a file, or that lets the browser store one ("signed").
2. Follow the file back through the function (_t12_flow.py) and see which checks protect it.
3. Name what is missing. One storing line gives one finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from breaksec.checks.auth._t01_code import Source, imported_file, is_code, parse
from breaksec.checks.input._t12_code import (
    argument_texts,
    chain_start,
    property_value,
    statement_end,
    without_strings,
)
from breaksec.checks.input._t12_flow import (
    CONTENT,
    ELSEWHERE,
    ENDING,
    SIZE,
    SVG,
    TYPE,
    Flow,
    Value,
)
from breaksec.checks.input._t12_limits import (
    bucket_limits,
    formidable_options,
    multer_options,
    resolve_text,
)
from breaksec.models import Finding, Label, Repo

MAX_SINKS = 200  # per file

# --- What each finding says ---

_CWE = "CWE-434: Unrestricted Upload of File with Dangerous Type"
_CWE_SIZE = "CWE-770: Allocation of Resources Without Limits or Throttling"
_GUIDANCE = (
    "On the server, before reading the file: refuse it if file.size is above your limit, "
    'and allow only the types you need, such as ["image/png", "image/jpeg"]. The browser '
    "only claims a type, so for files that others will see, check the first bytes too. "
    "Store the file under a name that you make, such as crypto.randomUUID() plus an "
    "ending that you choose. For multer, set limits.fileSize and fileFilter; for "
    "formidable, maxFileSize and filter. You can ignore this if the storage bucket has "
    "its own size limit and list of types, or if the code that calls this checks both."
)
_SIGNED_GUIDANCE = (
    "Put the limits into what you sign, because the browser sends the file without passing "
    "your server again: allowedContentTypes and maximumSizeInBytes for Vercel Blob, a "
    "content-length-range and a Content-Type condition for an S3 presigned POST, a checked "
    "ContentType and ContentLength for a presigned PUT, or file_size_limit and "
    "allowed_mime_types on the Supabase bucket."
)
_BUCKET_GUIDANCE = (
    "Give the bucket its own limits. In Supabase, set a file size limit and the allowed "
    "MIME types on the bucket (file_size_limit and allowed_mime_types), and check its "
    "access policies. If you set them in the dashboard, BREAK can't see them."
)
_MESSAGES = {
    "upload-unchecked": (
        "This stores a user's file with no type check and no size limit. Users can upload web "
        "pages or programs, and files big enough to fill the storage or crash the server. "
        "(Checks in the browser can be skipped, and BREAK only sees bucket limits that are "
        "written in the repo.)"
    ),
    "upload-no-type-check": (
        "This stores a user's file without checking its type. Users can upload a web page or a "
        "program and send others the link. In cloud storage, a check of only the end of the "
        "name is not enough: the type is stored separately, and the user chooses it too."
    ),
    "upload-no-size-limit": (
        "This stores a user's file without a size limit of your own. A few huge files can fill "
        "the storage, run up the bill or crash the server. (By default, Next.js limits only "
        "server actions, to 1 MB, and formidable allows 200 MB.)"
    ),
    "upload-user-file-name": (
        "This stores a file under a name, or with an ending, that the user chose. A name can "
        'replace someone else\'s file, and on a disk "../" can lead out of the upload folder. '
        "The type check doesn't help: the browser only claims a type, so a web page called "
        "photo.html can say that it is an image."
    ),
    "upload-allows-svg": (
        "The type check for this upload also allows SVG images. An SVG can contain scripts, "
        "which run on your site when someone opens a file that your own server hosts."
    ),
    "upload-checked-elsewhere": (
        "A function that BREAK can't read checks this upload before it is stored. BREAK can't "
        "tell whether that function checks both type and size."
    ),
    "upload-from-browser": (
        "This page sends the file from the browser straight to storage. Anyone can skip the "
        "checks in browser code, so only limits on the storage bucket itself count."
    ),
}
_SIGNED_MESSAGES = {
    "upload-unchecked": "with any type and any size",
    "upload-no-type-check": "of any type",
    "upload-no-size-limit": "of any size",
}
_WARNING_ONLY = {"upload-checked-elsewhere", "upload-from-browser"}


def _finding(
    path: str, line: int, rule: str, signed: bool = False, manual: bool = False
) -> Finding:
    message = _MESSAGES[rule]
    guidance = _GUIDANCE
    if signed:
        message = (
            "This lets the browser upload a file straight to storage "
            f"{_SIGNED_MESSAGES[rule]}. Anyone who can reach this code can use it to store web "
            "pages or huge files. BREAK sees no limit for it in the repo."
        )
        guidance = _SIGNED_GUIDANCE
    elif rule == "upload-from-browser":
        guidance = _BUCKET_GUIDANCE
    return Finding(
        rule_id=f"breaksec.t12.{rule}",
        path=path,
        line=line,
        message=message,
        guidance=guidance,
        label=Label.MANUAL_CHECK if manual or rule in _WARNING_ONLY else Label.DETECT_ONLY,
        cwe=_CWE_SIZE if rule == "upload-no-size-limit" else _CWE,
        owasp="A06:2025 Insecure Design",
    )


def _missing(flags: set[str], disk: bool = False) -> str | None:
    typed = TYPE in flags or (disk and ENDING in flags)
    if ELSEWHERE in flags and not (SIZE in flags and typed):
        return "upload-checked-elsewhere"
    if SIZE not in flags:
        return "upload-no-size-limit" if typed else "upload-unchecked"
    return None if typed else "upload-no-type-check"


# --- The places that store a file ---


@dataclass
class Sink:
    """One call that stores a file. `data` is the file; `key` is its name in storage."""

    kind: str  # cloud, disk or signed
    at: int  # where the finding points
    data: str = ""
    key: str = ""
    options: str = ""
    api: str = ""
    opener: int = 0

    def look(self, flow: Flow, position: int):
        value = flow.value(self.data, position) if self.data else None
        return value, dict(flow.names)


_METHOD = re.compile(
    r"\.\s{0,9}(upload|update|put|createSignedUploadUrl|uploadFiles|unsigned_upload|upload_large"
    r"|upload_stream|api_sign_request|pipe|mv|write|end)\s{0,9}(\()"
)
_FUNCTION = re.compile(
    r"(?<![\w$])(put|writeFile|writeFileSync|writeFileAsync|copyFile|copyFileSync|rename"
    r"|renameSync|appendFile|pipeline|createPresignedPost|handleUpload)\s{0,9}(\()"
)
_COMMAND = re.compile(r"\bnew\s{1,9}(PutObjectCommand|Upload)\s{0,9}(\()")
_ROUTER = re.compile(r"\bf\(\s{0,9}\{\s{0,9}(blob)\b")
_WRITER = re.compile(r"(?<![\w$])([\w$]{1,60})\s{0,9}=[^;\n]{0,80}?createWriteStream")
_STORE_NAMES = re.compile(r"(?i)(?:bucket|storage|blob|store|r2)\w{0,20}\??$")
_WORTH_READING = re.compile(
    r"upload|\.update\(|put|writeFile|copyFile|rename|appendFile|pipe|PutObject|createPresignedPost"
    r"|api_sign_request|\.mv\(|createWriteStream|multer|formidable|IncomingForm",
    re.IGNORECASE,
)


def _sinks(source: Source) -> list[Sink]:
    bare, code = source.bare, source.code
    found: list[Sink] = []
    # Looked up once: a hostile file has thousands of calls.
    writers = set(_WRITER.findall(code))
    streams, signs = "createWriteStream" in code, "getSignedUrl" in code
    tokens = "onBeforeGenerateToken" in code
    for match in _FUNCTION.finditer(bare):
        name, opener = match[1], match.start(2)
        before = bare[max(0, match.start() - 40) : match.start()].rstrip()
        if before.endswith(("function", "async")):
            continue
        if name in ("put", "handleUpload") and before.endswith("."):
            continue
        texts = argument_texts(source, opener)
        if name in ("handleUpload", "createPresignedPost"):
            if texts and (name == "createPresignedPost" or tokens):
                found.append(Sink("signed", match.start(), api=name, opener=opener))
        elif len(texts) > 1:
            if name == "put":
                options = texts[2] if len(texts) > 2 else ""
                found.append(Sink("cloud", match.start(), texts[1], texts[0], options))
            elif name == "pipeline":
                if streams:
                    found.append(Sink("disk", match.start(), texts[0], texts[-1]))
            else:
                data = 0 if name.startswith(("copy", "rename")) else 1
                found.append(Sink("disk", match.start(), texts[data], texts[1 - data]))
    for match in _METHOD.finditer(bare):
        name, opener, dot = match[1], match.start(2), match.start()
        chain = code[max(0, dot - 300) : dot].split(";")[-1]
        receiver = chain.rstrip()
        texts = argument_texts(source, opener)
        line = chain_start(source, dot)  # where `await supabase.storage` begins
        if name == "createSignedUploadUrl":
            found.append(Sink("signed", line, api=name, key=chain, opener=opener))
        elif name == "api_sign_request":
            found.append(Sink("signed", line, api=name, opener=opener))
        elif not texts:
            continue
        elif name == "pipe":
            if "createWriteStream" in texts[0] or texts[0] in writers:
                source_name = re.search(r"[\w$]{1,60}(?:\.stream\(\)|\)){0,2}$", receiver)
                found.append(Sink("disk", line, source_name[0] if source_name else "", texts[0]))
        elif name == "mv":
            found.append(Sink("disk", line, receiver.split()[-1] if receiver else "", texts[0]))
        elif name in ("write", "end"):
            writer = re.search(r"([\w$]{1,60})$", receiver)
            if writer and writer[1] in writers:
                found.append(Sink("disk", line, texts[0]))
        elif ".uploader" in receiver[-40:]:
            options = texts[-1] if len(texts) > 1 else ""
            if name == "upload_stream":
                # The bytes come later: stream.end(buffer) or something.pipe(stream).
                ended = re.compile(r"\.end(\()").search(bare, opener, opener + 1500)
                piped = re.compile(r"([\w$]{1,60})(?:\))?\.pipe\(").search(
                    bare, max(0, opener - 800), opener + 1500
                )
                sent = argument_texts(source, ended.start(1)) if ended else []
                data = sent[0] if sent else piped[1] if piped else ""
                if data:
                    found.append(Sink("cloud", line, data, options=texts[0], api="cloudinary"))
            else:
                found.append(Sink("cloud", line, texts[0], options=options, api="cloudinary"))
        elif name == "uploadFiles":
            found.append(Sink("cloud", line, texts[0]))
        elif len(texts) > 1 and name in ("upload", "update", "put"):
            storage = "storage" in chain or re.search(r"\.from\(", chain)
            if name == "update" and not storage:
                continue
            if name == "put" and not _STORE_NAMES.search(receiver):
                continue
            options = texts[2] if len(texts) > 2 else ""
            found.append(Sink("cloud", line, texts[1], texts[0], options, chain, opener))
    for match in _COMMAND.finditer(bare):
        close = source.pairs.get(match.start(2))
        if close is None:
            continue
        body = property_value(source, match.start(2), close, "Body")
        key = property_value(source, match.start(2), close, "Key") or ""
        if body:
            found.append(Sink("cloud", match.start(), body, key, api="s3"))
        elif match[1] == "PutObjectCommand" and signs:
            found.append(Sink("signed", match.start(), api="put", opener=match.start(2)))
    return found[:MAX_SINKS]


# --- One file ---


class _File:
    def __init__(self, repo: Repo, path: str, buckets: dict[str, set[str]], memo: dict) -> None:
        self.repo, self.path, self.buckets, self.memo = repo, path, buckets, memo
        self.source = parse(repo.files[path])
        code = self.source.code
        self.server = self.source.is_server_actions or bool(
            re.search(
                r"\b(?:req|request)\.(?:formData|json|body|files?\b)|[\"']use server[\"']", code
            )
        )
        self.browser = not self.server and bool(
            self.source.is_client
            or re.search(
                r"createBrowserClient|supabase[/-](?:client|browser)[\"']|target\.files", code
            )
        )

    def flow(self, position: int, sinks=()) -> tuple[Flow, object]:
        piece = next(p for p in reversed(self.source.pieces) if p.start <= position)
        flow = Flow(self.repo, self.path, piece.start, piece.end, memo=self.memo)
        return flow.run([(s.at, s) for s in sinks]), piece

    def findings(self) -> list[Finding]:
        sinks = _sinks(self.source)
        by_piece: dict[int, list[Sink]] = {}
        for sink in sinks:
            piece = next(p for p in reversed(self.source.pieces) if p.start <= sink.at)
            by_piece.setdefault(piece.start, []).append(sink)
        found = []
        self.used: set[str] = set()  # the upload libraries whose files are stored here
        for start, group in sorted(by_piece.items()):
            flow, piece = self.flow(start, group)
            for sink in group:
                if sink.at not in flow.seen:
                    continue
                if sink.kind == "signed":
                    result = self.signed(flow, sink)
                else:
                    result = self.stored(flow, piece, sink, *flow.seen[sink.at])
                if result:
                    rule, manual = result
                    line = self.source.line(sink.at)
                    found.append(_finding(self.path, line, rule, sink.kind == "signed", manual))
        found += self.libraries()
        found += self.routers()
        return found

    def stored(self, flow: Flow, piece, sink: Sink, value: Value | None, names: dict):
        if value is None or value.kind == "form" or value.part:
            return None
        disk = sink.kind == "disk"
        # Text from a request is an upload only for Cloudinary, which takes "data:image/..." text.
        if value.kind == "text" and not (
            sink.api == "cloudinary" and re.search(r"(?i)image|photo|file|data", sink.data)
        ):
            return None
        flags = set(flow.flags_at(value, sink.at))
        if value.param >= 0:
            key = ("callers", self.path, piece.start, value.param)
            if key not in self.memo:  # one helper can store in many lines
                self.memo[key] = self.callers(piece, value.param)
            callers = self.memo[key]
            if callers:
                flags |= set.intersection(*callers)
            elif value.kind == "param":
                return None  # nothing shows that this is a file
        if disk and not value.real and not self.used_as_file(flow, value, names):
            return None
        if value.root.startswith(("file-multer", "stream")):
            flags |= self.multer_flags()
            self.used.add("multer")
        flags |= self.formidable_flags(flow, value)
        bucket = self.bucket(sink)
        flags |= bucket
        rule = _missing(flags, disk)
        if rule:
            return rule, False
        if SIZE in bucket and TYPE in bucket:
            return None
        if disk:
            raw, part = self.user_name(flow, sink, value, names)
            if raw or (part and ENDING not in flags):
                return "upload-user-file-name", False
            if SVG in flags and not flags & {CONTENT, ENDING} and not part:
                return "upload-allows-svg", False
            return None
        replaces = sink.api == "s3" or re.search(r"upsert\s{0,9}:\s{0,9}true", sink.options)
        if replaces and re.fullmatch(
            r"\w+\.name|`[\w/-]*\$\{\w+\.name\}`", self.expanded(flow, sink.key, sink.at)
        ):
            return "upload-user-file-name", False
        if self.browser and "storage" in sink.api:
            return "upload-from-browser", False
        return None

    def used_as_file(self, flow: Flow, value: Value, names: dict) -> bool:
        """A form also holds text fields. Is this one used the way only a file can be?"""
        code = self.source.code[flow.start : flow.end]
        return any(
            re.search(
                rf"\b{re.escape(name)}(?![\w$])\s{{0,9}}(?:\.(?:arrayBuffer|stream|name|type|size)\b|(?:as|instanceof)\s{{1,9}}(?:unknown\s{{1,9}}as\s{{1,9}})?(?:File|Blob))",
                code,
            )
            for name in [n for n, v in names.items() if v.root == value.root and not v.part][:5]
        )

    def expanded(self, flow: Flow, expression: str, position: int, depth: int = 0) -> str:
        """`key` -> the expression that `const key = ...` gave it."""
        found = re.fullmatch(r"[A-Za-z_$]\w{0,60}", expression.strip())
        if not found or depth > 2:
            return expression.strip()
        pattern = rf"\b(?:const|let)\s{{1,9}}{re.escape(found[0])}\s{{0,9}}=\s{{0,9}}"
        earlier = list(re.compile(pattern).finditer(self.source.bare, flow.start, position))
        if not earlier:
            return expression.strip()
        declared = earlier[-1]
        end = statement_end(self.source, declared.end())
        return self.expanded(flow, self.source.code[declared.end() : end], position, depth + 1)

    def user_name(self, flow: Flow, sink: Sink, value: Value, names: dict) -> tuple[bool, bool]:
        """(the whole name that the user chose is in the path, a part of it is)"""
        text, seen = sink.key, set()
        for _ in range(3):
            for word in re.findall(r"(?<![\w$.])[A-Za-z_$]\w{0,60}", without_strings(text))[:20]:
                if word not in seen:
                    seen.add(word)
                    longer = self.expanded(flow, word, sink.at)
                    text += f" ; {longer}" if longer != word else ""
        raw = part = False
        for name, known in names.items():
            if known.root != value.root:
                continue
            word = rf"(?<![\w$.]){re.escape(name)}"
            member = rf"{word}[\w.?\[\]]{{0,40}}?\.(?:name|originalname|originalFilename)\b"
            if known.part in ("name", "ext") and re.search(
                rf"{word}(?![\w$])", without_strings(text)
            ):
                part = True
            for found in re.finditer(member, text):
                before = text[max(0, found.start() - 30) : found.start()]
                after = text[found.end() : found.end() + 20]
                if re.search(r"(?:extname|basename)\($", before) or re.match(
                    r"\??\.(?:split|replace|slice|match)\(", after
                ):
                    part = True
                else:
                    raw = True
        return raw, part

    def bucket(self, sink: Sink) -> set[str]:
        """The limits of the Supabase bucket that this call writes to."""
        chain = sink.api if sink.api else sink.key
        if not self.buckets:
            return set()
        receiver = re.search(r"([A-Za-z_$]\w{0,60})\s{0,9}\??$", chain)
        if ".from(" not in chain and receiver:  # const bucket = supabase.storage.from("x")
            declared = re.search(
                rf"\b{re.escape(receiver[1])}\s{{0,9}}=\s{{0,9}}([^;\n]{{0,200}})", self.source.code
            )
            chain = declared[1] if declared else chain
        name = re.search(r"\.from\(\s{0,9}([^()]{1,80}?)\s{0,9}\)", chain)
        if not name:
            return set()
        text = name[1]
        if not text.startswith(("'", '"', "`")):
            constant = re.search(
                rf"\b{re.escape(text)}\s{{0,9}}=\s{{0,9}}([\"'][\w.-]{{1,60}}[\"'])",
                self.source.code,
            )
            text = constant[1] if constant else ""
        if text:
            return set(self.buckets.get(text.strip("\"'`"), set()))
        # A name that BREAK can't read is only safe if every bucket has the limit.
        return set.intersection(*self.buckets.values())

    def signed(self, flow: Flow, sink: Sink):
        source = self.source
        checked = set(flow.flags_at(None, sink.at))
        close = source.pairs.get(sink.opener, sink.opener)
        text = source.code[sink.opener : close + 1]
        manual = False
        if sink.api == "createSignedUploadUrl":
            flags = self.bucket(Sink("cloud", sink.at, api=sink.key))
        elif sink.api == "handleUpload":
            text = resolve_text(self.repo, self.path, text)
            flags = {
                f
                for key, f in (("allowedContentTypes", TYPE), ("maximumSizeInBytes", SIZE))
                if key in text
            }
        elif sink.api == "api_sign_request":
            text = resolve_text(self.repo, self.path, text)
            if re.search(r"allowed_formats|upload_preset", text):
                return None
            flags, manual = set(), True
        elif sink.api == "createPresignedPost":
            text = resolve_text(self.repo, self.path, text)
            flags = {SIZE} if "content-length-range" in text else set()
            fixed = re.search(r"Content-Type[\"']?\s{0,9}[:,]\s{0,9}[\"'][\w-]{1,30}/", text)
            if fixed or ("Content-Type" in text and TYPE in checked):
                flags.add(TYPE)
        else:  # a presigned PUT: only what is part of the signature is enforced
            kind = property_value(source, sink.opener, close, "ContentType")
            length = property_value(source, sink.opener, close, "ContentLength")
            flags = set()
            if kind and (kind.startswith(('"', "'")) or TYPE in checked):
                flags.add(TYPE)
            if length and (length[0].isdigit() or SIZE in checked):
                flags.add(SIZE)
        if ELSEWHERE in checked and sink.api in ("put", "createPresignedPost"):
            flags |= {SIZE, TYPE}
        rule = _missing(flags)
        return (rule, manual) if rule else None

    def callers(self, piece, index: int) -> list[set[str]]:
        """For a helper that stores its parameter: what each caller checked before the call."""
        if not piece.name or self.server:
            return []  # a route or server action is called over the network
        found: list[set[str]] = []
        for path, text in self.repo.files.items():
            if len(found) >= 20 or piece.name not in text or not is_code(path):
                continue
            other = parse(text)
            local = (
                piece.name
                if path == self.path
                else next(
                    (
                        name
                        for name, (original, origin) in other.imports.items()
                        if original in (piece.name, "default")
                        and imported_file(self.repo, path, origin) == self.path
                    ),
                    None,
                )
            )
            if not local:
                continue
            for call in list(
                re.finditer(rf"(?<![\w$.]){re.escape(local)}\s{{0,9}}(\()", other.bare)
            )[:10]:
                before = other.bare[max(0, call.start() - 30) : call.start()].rstrip()
                if before.endswith("function"):
                    continue
                texts = argument_texts(other, call.start(1))
                if index >= len(texts):
                    continue
                probe = Sink("cloud", call.start(), texts[index])
                flow, _ = _File(self.repo, path, self.buckets, self.memo).flow(
                    call.start(), [probe]
                )
                value = flow.seen.get(probe.at, (None, {}))[0]
                if value and value.kind in ("file", "list") and not value.part:
                    found.append(set(flow.flags_at(value, probe.at)))
        return found

    # --- Upload libraries ---

    def _library_calls(self, pattern: str):
        """(path, position, options) of every multer(...) or formidable(...) this file can use."""
        paths = [self.path]
        for _, origin in self.source.imports.values():
            if (other := imported_file(self.repo, self.path, origin)) and other not in paths:
                paths.append(other)
        for path in paths[:20]:
            source = parse(self.repo.files[path])
            for match in re.finditer(pattern, source.bare):
                close = source.pairs.get(match.start(1), match.start(1))
                text = source.code[match.start(1) : close + 1]
                yield path, match.start(), resolve_text(self.repo, path, text)

    def multer_flags(self) -> set[str]:
        every = [multer_options(t)[0] for _, _, t in self._library_calls(r"\bmulter\s{0,9}(\()")]
        return set.intersection(*every) if every else set()

    def formidable_flags(self, flow: Flow, value: Value) -> set[str]:
        flags: set[str] = set()
        pattern = r"\b(?:formidable|IncomingForm)\s{0,9}(\()"
        code = self.source.code
        if not re.search(r"formidable|IncomingForm", code):
            return flags
        calls = list(self._library_calls(pattern))
        if not calls:
            return flags
        self.used.add("formidable")
        flags = set.intersection(*[formidable_options(t)[0] for _, _, t in calls])
        # The type and size can also be checked after the library has read the form.
        return flags | {f for f in flow.flags_at(None, flow.end) if f in (TYPE, SIZE)}

    def libraries(self) -> list[Finding]:
        """A library that writes the file to disk itself, when no later line stores it."""
        found = []
        code, bare = self.source.code, self.source.bare
        for name, pattern, options in (
            ("multer", r"\bmulter\s{0,9}(\()", multer_options),
            ("formidable", r"\b(?:formidable|IncomingForm)\s{0,9}(\()", formidable_options),
        ):
            if name in self.used:
                continue
            for match in re.finditer(pattern, bare):
                close = self.source.pairs.get(match.start(1), match.start(1))
                flags, stores = options(
                    resolve_text(self.repo, self.path, code[match.start(1) : close + 1])
                )
                if not stores:
                    continue
                if name == "formidable" and re.search(r"if\s{0,9}\([^\n]{0,200}\.mimetype\b", code):
                    flags.add(TYPE)
                if rule := _missing(flags):
                    found.append(_finding(self.path, self.source.line(match.start()), rule))
        return found

    def routers(self) -> list[Finding]:
        """UploadThing: `blob` allows every type."""
        if "createUploadthing" not in self.source.code:
            return []
        return [
            _finding(self.path, self.source.line(m.start()), "upload-no-type-check", signed=True)
            for m in _ROUTER.finditer(self.source.bare)
        ]


def check(repo: Repo) -> list[Finding]:
    buckets = bucket_limits(repo)
    memo: dict = {}
    found: dict[tuple[str, int], Finding] = {}
    for path, text in repo.files.items():
        if is_code(path) and _WORTH_READING.search(text):
            for finding in _File(repo, path, buckets, memo).findings():
                found.setdefault((path, finding.line), finding)
    return list(found.values())
