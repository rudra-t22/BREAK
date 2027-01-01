"""Follow an uploaded file through one function, and into the helpers that it calls.

The function is read from top to bottom. Two things are remembered about each variable:

    names     which upload it holds, or which fact about it: its name, type or size
    verdicts  which checks its value answers, as in `const ok = file.size < MAX`

A check counts only if the code acts on it: the function stops (`if (...) return`), a helper
throws, or the file is stored inside the `if`. A check that only logs changes nothing.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from itertools import islice, zip_longest
from typing import NamedTuple

from breaksec.checks.auth._t01_code import Piece, Source, bound_names, find_declaration, parse
from breaksec.checks.input import _t12_code as js
from breaksec.checks.input import _t12_limits as limits
from breaksec.checks.input._t12_limits import ELSEWHERE, SIZE, TYPE

MAX_EVENTS = 1500  # per function; real functions have a few dozen
MAX_DEPTH = 2  # a helper in a helper


class Check(NamedTuple):
    flag: str
    start: int  # the check protects the file from here...
    end: int  # ...to here
    throws: bool  # a check that throws also protects the code that called the function


@dataclass(frozen=True)
class Value:
    """An upload in a variable. Copies share the list of checks, because it is one upload."""

    kind: str  # form, field (of a form), text (from JSON), list, file, library (multer's file)
    part: str = ""  # name, type or size, if it is only a fact about the file
    known: frozenset[str] = frozenset()  # flags that hold for this copy only
    checks: list[Check] = field(default_factory=list)
    # From where it was unpacked: a check of `body` is for all of { image, title }, but a check
    # of `title` says nothing about `image`.
    shared: list[Check] = field(default_factory=list)

    def flags(self, position: int) -> frozenset[str]:
        return self.known | {
            c.flag for c in self.checks + self.shared if c.start <= position <= c.end
        }


_NAME = r"[A-Za-z_$][\w$]{0,60}"
# const file = ..., const { file } = ..., file = ..., for (const file of ...)
_ASSIGNMENT = re.compile(
    r"(?:\b(const|let|var)\s{1,9}|(?:^|[;{}])\s{0,99})"
    r"(\{[^{}=;]{0,300}\}|\[[^\[\]=;]{0,200}\]|[A-Za-z_$][\w$]{0,60})"
    r"\s{0,9}(?:(?::[^=;\n]{0,120})?=(?![=>])|\bof\b)\s{0,99}",
    re.M,
)
_EACH = re.compile(r"\.\s{0,9}(map|forEach)\(\s{0,9}(?:async\s{1,9})?\(?\s{0,9}(" + _NAME + ")")
# files.some((file) => ...) asks the same about every file, and is often in the `if` itself
_ASKED = re.compile(r"\.\s{0,9}(some|every|find|findIndex)\(\s{0,9}\(?\s{0,9}(" + _NAME + ")")
_LOOP = re.compile(r"\bfor\s{0,9}\([^{};]{1,300}\)\s{0,9}\Z")
_TYPED = re.compile(
    r"(?<![\w$])(" + _NAME + r")\??\s{0,9}:\s{0,9}"
    r"(?:(FormData)|(FileList|File\[\]|Array<File>)|(?:File|Blob))\b"
)
_IF = re.compile(r"\b(if|switch)\s{0,9}(\()")
_LEAVES = re.compile(r"\b(?:return|continue|break|throw)\b|\b(?:reject|notFound|redirect)\(")
_STOPS = re.compile(r"\b(?:return|throw)\b|\b(?:reject|notFound|redirect)\(")
_CALL = re.compile(r"(?<![\w$])(" + _NAME + r")\s{0,9}(\()")
_RETURN = re.compile(r"\breturn\b|=>(?!\s{0,9}\{)")
_PARAMETERS = re.compile(r"\bfunction\b[^()]{0,100}(\()|=\s{0,9}(?:async\s{0,9})?(\()")

# busboy.on("file", (name, file, info) => ...)
_ON_FILE = re.compile(
    r"\.on\(\s{0,9}([\"'])file\1\s{0,9},\s{0,99}(?:async\s)?(?:function\s?)?\(([^()]{1,300})\)"
)
# createServerFn().validator((form: FormData) => form).handler(async ({ data }) => ...)
_HANDLER = re.compile(
    r"\.handler\(\s{0,99}(?:async\s)?\(\s{0,99}\{[^{}()]{0,100}?\bdata\b(?:\s?:\s?(\w{1,60}))?"
)
_GIVES_FORM = re.compile(r"\bFormData\b")
_GIVES_FILE = re.compile(r"\binstanceof\s(?:File|Blob)\b|\bas\s(?:File|Blob)\b|z\.file\(")
# Where a file comes from, or the name of a variable that may hold one.
_ATOM = re.compile(
    r"(?P<form>[\w$.]{1,60}\.(?:formData\(\)|parseBody\([^()]{0,60}\)))"  # parseBody: Hono
    r"|(?P<library>\b(?:req|request)\.(?:files?|parts|saveRequestFiles)\b|\bparse\(\s{0,9}(?:req|request)\b(?!\.))"
    # what the browser says about a file that is the whole request
    r"|(?P<header>\b(?:req|request)\.headers(?:\.get\(|\[)[\"'] {12}[\"'][)\]])"
    r"|(?P<list>\b(?:target|currentTarget|dataTransfer|current)[?!]?\.files\b)"
    r"|(?P<file>\b(?:req|request)\.(?:(?:arrayBuffer|blob)\(\)|body\b(?!\??\.))"
    r"|\buseState(?:<\s{0,9}(?:File|Blob)\b|\(null\)))"
    r"|(?P<text>\b(?:req|request)\.(?:json\(\)|body\b))"
    r"|(?<![\w$.])(?P<name>" + _NAME + ")"
)
_GET = re.compile(r"\s{0,9}\)?[!?]?\s{0,9}\.(get|getAll)\(([^()]{0,80})\)")
_MEMBER = re.compile(r"[!?]{0,2}\s{0,9}(?:\.([\w$]{1,60})(?![\w$(])|\.?\[[^\[\]]{0,60}\])")
_BYTES = re.compile(r"[!?]{0,2}\.(?:arrayBuffer|stream|bytes)\(")
# Calls that give back the file that they get. After any other call, BREAK stops following it.
_HANDS_ON = re.compile(
    r"(?:Buffer\.from|Buffer\.concat|Uint8Array|Blob|File|fromWeb|Readable\.from|Array\.from"
    r"|Object\.fromEntries|readFile|readFileSync|createReadStream|sharp|extname|basename|join"
    r"|decode|(?<!JSON\.)parse|safeParse|parseAsync|safeParseAsync"
    r"|\w*(?:[cC]ompress|[rR]esize|[cC]onvert|[oO]ptimi[sz]e)\w*"
    r"|(?:(?:[fF]ile|[bB]lob|[iI]mage|[sS]tream)T|\bt)o(?:Buffer|Bytes|Base64))$"
)
_DECODES = re.compile(r"base64[\"']|\b(?:decode|atob)\(")
_SOUNDS_LIKE_A_CHECK = re.compile(r"(?i)valid|check|verify|assert|ensure|allowed")

# How a condition looks when it checks a part of the file: (what stands before it, after it).
_LOOKED_UP = (
    r"(?:includes|indexOf|has|test)\(|hasOwn\([\w$.]{1,60},|[\w\])]\["  # TYPES.includes(file.type)
)
_CHECKED = {
    "size": (
        r"(?<![\w.])(?!0\s)[\w.)\]]{1,60}\s{0,9}[<>]=?",  # MAX < file.size, but not 0 < file.size
        r"[^&|;,?{}]{0,60}?(?<![=-])[<>]=?(?!\s{0,9}0(?![\d_.]))",
    ),
    "type": (
        _LOOKED_UP + r"|[!=]==?|\bswitch\s{0,9}\(",
        r"\s{0,9}(?:[!=]==?|in\b)|\.(?:startsWith|match|endsWith|includes)\(",
    ),
    "name": (_LOOKED_UP, r"[^;&|]{0,80}?\.(?:endsWith|match)\("),
    # The content itself: /^data:image/.test(text), or the first bytes: buffer[0] === 0x89
    "": (
        r"(?:test|exec)\((?:String\()?",
        r"\s{0,9}[!=]==?\s{0,9}0x|\.(?:startsWith|match|subarray|slice|toString)\(",
    ),
}


# type !== "avatar" is about the purpose of the upload, not about what kind of file it is.
_OTHER_TYPE = re.compile(
    r"\s{0,9}[!=]==?\s{0,9}([\"'])(?!(?i:image|video|audio|pdf|png|jpe?g|gif|webp|avif|svg|csv|txt"
    r"|text|json|zip|docx?|xlsx?|mp[34]|wav|webm|mov)\1)[\w-]{1,40}\1"
)


def part_of(name: str) -> str:
    """fileSize -> size, contentType -> type, originalname -> name."""
    parts = r"(?i)(?:(?P<size>size|length)|(?P<type>type|mime)|(?P<name>(?<!newFile)name))$"
    found = re.search(parts, name)  # (formidable makes newFilename itself)
    return found.lastgroup if found else ""


def _checked(source: Source, part: str, start: int, end: int) -> str:
    """The flag for a mention that is compared with something, as in `file.size > MAX`."""
    before, after = _CHECKED[part]
    if part == TYPE and _OTHER_TYPE.match(source.code, end):
        return ""
    if not part and not re.search(r"data:|image/|0x|[\"']hex[\"']|\.equals\(", source.code):
        return ""
    if re.compile(after).match(source.bare, end) or re.search(
        rf"(?:{before})\s{{0,9}}\Z", source.bare[max(0, start - 80) : start]
    ):
        return part or TYPE
    return ""


class Flow:
    """One function. `scan` holds what all functions share: the repo, sinks and results."""

    def __init__(self, scan, path: str, piece: Piece, given=(), depth: int = 0) -> None:
        self.scan, self.path, self.piece, self.depth = scan, path, piece, depth
        self.source: Source = parse(scan.repo.files[path])
        self.names = {"formData": Value("form"), "acceptedFiles": Value("list")}
        self.verdicts: dict[str, list[tuple[Value, str]]] = {}
        self.sources: dict[object, Value] = {}  # request.formData() is the same form each time
        self.about_request: list[Check] = []  # checks of a file that is the whole request
        self.returned: set[str] = set()  # flags in what the function returns
        code = self.source.code[piece.start : piece.end]
        self.is_action = self.source.is_server_actions or "use server" in code
        self._read_parameters(given)
        if "createServerFn" in code:
            self._read_server_function()

    def _read_server_function(self) -> None:
        """TanStack Start: anyone can call it, and `data` is what the validator gives back."""
        handler = _HANDLER.search(self.source.code, self.piece.start, self.piece.end)
        if handler:
            before = self.source.code[self.piece.start : handler.start()]
            before = limits.with_constants(self.scan.repo, self.path, before)
            is_file = _GIVES_FILE.search(before)
            kind = "file" if is_file else "form" if _GIVES_FORM.search(before) else "text"
            known = {SIZE} if re.search(r"\.size\b", before) else set()
            known |= {TYPE} if re.search(r"\.type\b", before) else set()
            known |= limits.written_limits("schema", before)
            self.names[handler[1] or "data"] = Value(kind, known=frozenset(known))

    def _on_file(self, position: int, match: re.Match[str]) -> None:
        """The stream that busboy gives, and what it tells about it."""
        known = limits.written_limits("library", self.source.code)
        value = Value("library", known=known)
        for name in [part.split(":")[0].strip() for part in match[2].split(",")][1:]:
            self.names[name] = replace(value, part=part_of(name))

    def _read_parameters(self, given) -> None:
        """`given` is what a caller passes in; it is empty if the function is read by itself."""
        start = self.piece.start
        found = _PARAMETERS.search(self.source.bare, start, min(self.piece.end, start + 500))
        texts = js.arguments(self.source, found.start(found.lastindex)) if found else []
        for text, value in zip_longest(texts, given[: len(texts)]):
            is_object = text.startswith("{")  # function save({ file, name }: Props)
            target = text.partition("}")[0] if is_object else text.split(":")[0].rstrip("?")
            for name in bound_names(target):
                if value and not (is_object and part_of(name)):
                    self.names[name] = value
                elif self.is_action and "string" in text:
                    self.names[name] = Value("text")  # anyone can call a server action

    # --- Reading the function from top to bottom ---

    def run(self) -> Flow:
        bare, start, end = self.source.bare, self.piece.start, self.piece.end
        events = []
        for order, pattern, handler in (
            (0, _TYPED, self._typed),
            (1, _EACH, self._each),
            (2, _IF, self._condition),
            (3, _CALL, self._call),
            (3, _RETURN, self._return),
        ):
            events += [(m.start(), order, handler, m) for m in pattern.finditer(bare, start, end)]
        for m in islice(_ON_FILE.finditer(self.source.code, start, end), 20):
            events.append((m.start(), 0, self._on_file, m))
        for m in list(_ASSIGNMENT.finditer(bare, start, end))[:MAX_EVENTS]:
            # A variable has its new value only after the whole statement.
            events.append((js.expression_end(self.source, m.end()), 5, self._bind, m))
        for sink in self.scan.find_sinks(self.source):
            if start <= sink.at < end:
                events.append((sink.at, 4, self._store, sink))
        events.sort(key=lambda e: e[:2])
        for position, _, handler, match in events[:MAX_EVENTS]:
            handler(position, match)
        for _, _, handler, sink in events[MAX_EVENTS:]:
            if handler == self._store:
                self.scan.results.setdefault((self.path, sink), []).append(
                    ("upload-not-followed", False)
                )
        return self

    def _store(self, position: int, sink) -> None:
        self.scan.store(self, sink)

    def _typed(self, position: int, match: re.Match[str]) -> None:
        kind = "form" if match[2] else "list" if match[3] else "file"
        self.names.setdefault(match[1], Value(kind))

    def _bind(self, end: int, match: re.Match[str]) -> None:
        expression = self.source.code[match.end() : end]
        value, verdict = self.value(expression), self.judge(expression, end)
        target = self.source.code[match.start(2) : match.end(2)]
        for name in bound_names(target):
            self.verdicts[name] = verdict
            if value and target[0] == "{":
                kind = "text" if "body" in expression else value.kind
                part = part_of(name)
                own = value.checks if part else []
                self.names[name] = replace(
                    value, kind=kind, part=part, checks=own, shared=value.checks
                )
            elif value:
                self.names[name] = value
            elif match[1]:
                self.names.pop(name, None)

    def _each(self, position: int, match: re.Match[str]) -> None:
        """files.map((file) => ...)"""
        files = self.source.code[js.chain_start(self.source, match.start(1)) : position]
        if value := self.value(files):
            self.names[match[2]] = value

    def _condition(self, position: int, match: re.Match[str]) -> None:
        source = self.source
        close = source.pairs.get(match.start(2), position)
        found = self.judge(source.code[position : close + 1], position)
        body = re.compile(r"\s*+").match(source.bare, close + 1).end()
        body_end = source.pairs.get(body) if source.bare[body : body + 1] == "{" else None
        body_end = body_end or js.expression_end(source, body)
        inside = source.bare[body : body_end + 1]
        has_else = re.compile(r"[;}]?\s{0,99}else\b").match(source.bare, body_end)
        end, stops_all = body_end, re.search(r"\b(?:return|throw)\b", inside)
        if has_else:
            other = source.bare[has_else.end() : js.expression_end(source, has_else.end() + 1)]
        # `break` only ends a switch, and an `else` may store the other files too.
        stops = _STOPS if match[1] == "switch" else _LEAVES
        if stops.search(inside) or (has_else and _LEAVES.search(other)):
            end = js.block_end(source, position, self.piece.end)
            opener = source.pairs.get(end, 0)
            # for (const file of files) { if (bad(file)) return }: after it, every file is fine
            if stops_all and _LOOP.search(source.bare[max(opener - 400, 0) : opener]):
                if not re.search(r"\b(?:continue|break)\b", source.bare[opener:position]):
                    end = js.block_end(source, opener, self.piece.end)
        for value, flag in found:
            value.checks.append(Check(flag, body, end, "throw" in inside))

    def _call(self, position: int, match: re.Match[str]) -> None:
        """A helper or a schema that throws protects everything after it."""
        outer = js.block_end(self.source, position, self.piece.end)
        for value, flag, throws in self.call(self.source, match, position):
            if throws:
                value.checks.append(Check(flag, position, outer, True))

    def _return(self, position: int, match: re.Match[str]) -> None:
        text = self.source.code[match.end() : js.expression_end(self.source, match.end())]
        self.returned |= {flag for _, flag in self.judge(text, position)}

    # --- What an expression says ---

    def mentions(self, source: Source) -> Iterator[tuple[Value, int, int]]:
        """Each place that names an upload, or a part of one: (what it is, start, end)."""
        for atom in islice(_ATOM.finditer(source.bare), 200):
            if not atom["name"] and atom[0] not in self.sources:
                known = limits.library_limits(self.source.code) if atom["library"] else ()
                if atom["library"] and source.bare.startswith("(", atom.end()):  # Fastify
                    options = limits.written_limits("library", source.code[atom.end() :])
                    known = self.scan.multipart | options
                if atom["form"] and "bodyLimit(" in self.source.code:  # Hono's limit for a request
                    known = {SIZE}
                value = Value(atom.lastgroup, known=frozenset(known))
                if atom["header"]:
                    if "content-type" not in source.code[atom.start() : atom.end()].lower():
                        continue
                    value = Value("file", part=TYPE, checks=self.about_request)
                elif atom["file"]:
                    value = replace(value, shared=self.about_request)
                self.sources[atom[0]] = value
            value = self.names.get(atom[0]) if atom["name"] else self.sources[atom[0]]
            if not value:
                continue
            end = atom.end()
            if value.kind == "form" and (get := _GET.match(source.code, end)):
                kind = "list" if get[1] == "getAll" else "field"
                key = (id(value.checks), get[2])
                value = self.sources.setdefault(key, Value(kind, known=value.known))
                end = get.end()
            if (
                source.bare.endswith("String(", 0, atom.start())
                and source.bare[end : end + 1] == ")"
            ):
                end += 1  # String(image).length
            while not value.part and (member := _MEMBER.match(source.bare, end)):
                part = part_of(member[1] or "")
                if not (value.kind == "list" and member[1] == "length"):
                    value = replace(value, part=part)
                end = member.end()
            if _BYTES.match(source.bare, end):
                value = replace(value, kind="file")
            yield value, atom.start(), end

    def value(self, text: str) -> Value | None:
        """The upload that this expression stands for, or else a fact about one."""
        source = js.read(text[: js.LONGEST])
        fact = None
        for value, start, end in self.mentions(source):
            calls = js.calls_around(source, start)
            if not all(_HANDS_ON.search(call) for call in calls):
                continue
            if "sharp" in calls:  # saved again as a picture, whatever came in
                value = replace(value, known=value.known | {TYPE})
            if source.bare.startswith(".filter(", end):  # it may have dropped bad files
                value = replace(value, known=value.known | {ELSEWHERE})
            if re.search(r"\bas\s{1,9}string\b", source.bare):
                value = replace(value, kind="text")
            elif value.kind == "text" and _DECODES.search(source.code):
                value = replace(value, kind="file")
            if not value.part:
                return value
            fact = fact or value
        return fact

    def judge(self, text: str, position: int) -> list[tuple[Value, str]]:
        """Which uploads this condition or answer checks, and what it checks about them."""
        source = js.read(text[: js.LONGEST])
        found = []
        for name in set(re.findall(r"(?<![\w$.])" + _NAME, source.bare)):
            found += self.verdicts.get(name, [])
        for match in islice(_ASKED.finditer(source.bare), 20):
            files = source.code[js.chain_start(source, match.start(1)) : match.start()]
            if files in self.names:
                self.names[match[2]] = self.names[files]
        for value, start, end in self.mentions(source):
            if flag := _checked(source, value.part, start, end):
                found.append((value, flag))
        for match in islice(_CALL.finditer(source.bare), 20):
            found += [(value, flag) for value, flag, _ in self.call(source, match, position)]
        return found

    def all_flags(self, position: int) -> set[str]:
        """What was checked about any upload. (A signed upload has no file yet.)"""
        uploads = [*self.names.values(), *self.sources.values()]
        return set().union(*(value.flags(position) for value in uploads))

    # --- Helpers and schemas ---

    def call(self, source, match: re.Match[str], position: int) -> list[tuple[Value, str, bool]]:
        """What a call checks: (which upload, which flag, does the call throw if it is wrong?)"""
        name = match[1]
        receiver = source.code[js.chain_start(source, match.start()) : match.start()]
        is_schema = name.removesuffix("Async") in ("parse", "safeParse") and receiver != "JSON."
        helper = None if receiver else find_declaration(self.scan.repo, self.path, name)
        looks_inside = name.startswith("fileTypeFrom")  # the file-type package
        if not (is_schema or helper or looks_inside or _SOUNDS_LIKE_A_CHECK.search(name)):
            return []
        values = [self.value(text) for text in js.arguments(source, match.start(2))]
        if not any(values):
            return []
        if looks_inside:
            answer = {(TYPE, False)}
        elif is_schema:
            schema = limits.with_constants(self.scan.repo, self.path, receiver)
            readable = re.search(r"\bz\s{0,9}\.", schema)
            flags = limits.written_limits("schema", schema) if readable else {ELSEWHERE}
            answer = {(flag, name.startswith("parse")) for flag in flags}
        elif helper:
            answer = self._follow(*helper, values, position)
        else:
            answer = {(ELSEWHERE, True)}
        return [(value, flag, throws) for value in values if value for flag, throws in answer]

    def _follow(self, path: str, piece: Piece, values, position: int) -> set[tuple[str, bool]]:
        """Read a helper with these arguments. Files that it stores are reported there."""
        if self.depth >= MAX_DEPTH or (path, piece) == (self.path, self.piece):
            return set()
        known = frozenset().union(*(value.flags(position) for value in values if value))
        checks: list[Check] = []
        given = [replace(v, known=known, checks=checks) if v else None for v in values]
        key = (path, piece.start, repr(given))
        if key not in self.scan.helpers:
            self.scan.helpers[key] = set()  # for helpers that call each other
            flow = Flow(self.scan, path, piece, given, self.depth + 1).run()
            answer = {(c.flag, c.throws) for c in checks} | {(f, False) for f in flow.returned}
            self.scan.helpers[key] = answer
        return self.scan.helpers[key]
