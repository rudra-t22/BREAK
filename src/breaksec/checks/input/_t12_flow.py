"""Follow an uploaded file through one function, and into the helpers that it calls.

The code is read from top to bottom. Three things are remembered:

    names     which variables hold the file, its name, its type or its size
    checks    from where to where a size or type check protects the file
    verdicts  variables that hold the answer of a check, such as `const ok = file.size < MAX`

A check counts only if the code acts on it: it leaves the function (`if (...) return`), throws,
or stores the file only inside the `if`. A check that just logs, or whose answer nobody reads,
changes nothing. The flags are:

    size     the size is limited          content   the bytes themselves were looked at
    type     the type is limited          elsewhere a function BREAK can't see checked it
    ending   the ending of the name       svg       the type check also lets SVG through
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

from breaksec.checks.auth._t01_code import Source, find_declaration, is_code, parse
from breaksec.checks.input._t12_code import (
    LONGEST,
    argument_texts,
    block_end,
    chain_start,
    statement_end,
    without_strings,
)
from breaksec.models import Repo

SIZE, TYPE, ENDING, CONTENT, SVG, ELSEWHERE = (
    "size",
    "type",
    "ending",
    "content",
    "svg",
    "elsewhere",
)
NOTHING: frozenset[str] = frozenset()
MAX_EVENTS = 1500  # per function; real functions have a few dozen
MAX_DEPTH = 3  # helper in a helper in a helper


@dataclass(frozen=True)
class Value:
    """What one variable holds."""

    root: str  # which upload it is, so that a check of one file says nothing about another
    kind: str = "file"  # file, list, form, text (from a request) or param
    part: str = ""  # "", name, type, size or ext: only a fact about the file
    flags: frozenset[str] = NOTHING  # checks that travel with this value
    param: int = -1  # which parameter of the function it came from
    real: bool = True  # False: a form field, which may be plain text and not a file


@dataclass(frozen=True)
class Check:
    root: str
    flag: str
    start: int
    end: int
    throws: bool  # a throwing check also protects the code that calls the function


_NAME = r"[A-Za-z_$][\w$]{0,60}"
_DECLARATION = re.compile(
    r"\b(?:const|let|var)\s{1,9}(\{[^{}=;]{0,300}\}|\[[^\[\]=;]{0,200}\]|" + _NAME + ")"
    r"\s{0,9}(?::[^=;\n]{0,120})?=(?![=>])\s{0,99}"
)
_ASSIGNMENT = re.compile(r"(?:^|[;{}])[ \t\n]{0,99}(" + _NAME + r")\s{0,9}=(?![=>])\s{0,9}", re.M)
_FOR_OF = re.compile(
    r"\bfor\s{0,9}(?:await\s{0,9})?\(\s{0,9}(?:const|let|var)\s{1,9}"
    r"(\[[^\[\]]{0,100}\]|\{[^{}]{0,100}\}|" + _NAME + r")\s{1,9}(?:of|in)\s{1,9}"
)
_EACH = re.compile(
    r"\.(?:map|forEach|filter|flatMap)\s{0,9}(\()\s{0,9}(?:async\s{1,9})?(?:function\s{0,9})?"
    r"\(?\s{0,9}(" + _NAME + ")"
)
_ON_FILE = re.compile(
    r"\.on\(\s{0,9}[\"']file[\"']\s{0,9},\s{0,9}(?:async\s{1,9})?(?:function\s{0,9})?"
    r"\(([^()]{0,200})\)"
)
_RETURN = re.compile(r"\breturn\b|\)\s{0,9}(?::\s{0,9}[\w<>\[\] ]{1,40})?=>(?!\s{0,9}\{)")
_PARSE_CALLBACK = re.compile(
    r"\.parse\(\s{0,9}(?:req|request)\s{0,9},\s{0,9}(?:async\s{1,9})?(?:function\s{0,9})?"
    r"\(\s{0,9}\w{1,30}\s{0,9},\s{0,9}\w{1,30}\s{0,9},\s{0,9}(\w{1,30})"
)
_TYPED = re.compile(
    r"(" + _NAME + r")\??\s{0,9}:\s{0,9}(?:readonly\s{1,9})?"
    r"(FormData|FileList|File\[\]|Array<File>|File|Blob)\b"
)
_UNTYPED = re.compile(r"\b(acceptedFiles|formData)\b(?=\s{0,9}(?:[,)}]|:\s{0,9}any))")
_SETTER = re.compile(r"\bset([A-Z][\w$]{0,40})\(")
_IF = re.compile(r"\b(if|switch)\s{0,9}\(")
_ASSERT = re.compile(r"\b(?:assert|invariant|ok)\s{0,9}(\()")
_CALL = re.compile(r"(?<![\w$])(" + _NAME + r")(?:\.(parse|safeParse)(?:Async)?)?\s{0,9}(\()")
_KEYWORDS = frozenset("if for while switch catch return function await typeof new super".split())
_EXIT = re.compile(
    r"\b(?:return|continue|break)\b|\b(?:reject|notFound|redirect)\(|\bres\.(?:status|writeHead)\b"
)
_THROW = re.compile(r"\bthrow\b|\bres\.(?:status|writeHead)\b")
_STATE = re.compile(
    r"\bconst\s{1,9}\[\s{0,9}(" + _NAME + r")\s{0,9},[^\]\n]{0,60}\]\s{0,9}=\s{0,9}"
    r"(?:React\.)?useState\s{0,9}<\s{0,9}(?:File|Blob)\b"
)
_SERVER_ACTION = re.compile(r"[\"']use server[\"']")
_PARAMETERS = re.compile(
    r"(?:\bfunction\b\s{0,9}\*?\s{0,9}[\w$]{0,60}\s{0,9}(?:<[^<>()]{0,100}>)?|=\s{0,9}(?:async\s{0,9})?)"
    r"(\()"
)
# Functions of other packages that say something about a file.
_LOOKS_INSIDE = re.compile(
    r"(?i)^(?:filetypefrom\w+|\w*(?:magic|signature|sniff|detect)\w*|is_?(?:png|jpe?g|image|pdf)\w*"
    r"|imagesize|getimagesize)$"
)
_SOUNDS_LIKE_A_CHECK = re.compile(r"(?i)^\w*(?:valid|check|verify|assert|ensure|allowed)\w*$")
# Functions that hand on the file that they get.
_HANDS_ON = re.compile(
    r"^(?:Buffer\.from|Buffer\.concat|new (?:Uint8Array|Blob|File|DataView)|Readable\.fromWeb"
    r"|Readable\.from|Array\.from|Object\.values|(?:fs\.|fsp\.|fs\.promises\.)?readFile(?:Sync)?"
    r"|(?:fs\.)?createReadStream|\w*(?:[cC]ompress|[rR]esize|[cC]onvert|[oO]ptimi[sz]e|[bB]uffer)\w*)"
    r"\s{0,9}\("
)


class Flow:
    """The analysis of one top-level declaration, such as a route handler or a component."""

    def __init__(
        self, repo: Repo, path: str, start: int, end: int, depth: int = 0, seed=None, memo=None
    ) -> None:
        self.repo, self.path, self.start, self.end, self.depth = repo, path, start, end, depth
        self.source: Source = parse(repo.files[path])
        self.memo = {} if memo is None else memo
        self.names: dict[str, Value] = {}
        self.verdicts: dict[str, frozenset[tuple[str, str]]] = {}
        self.checks: list[Check] = []
        self.returned: set[tuple[str, str]] = set()  # flags in what the function returns
        self.seen: dict[int, object] = {}  # position of a sink -> what was known there
        code = self.source.code[start:end]
        self.is_action = self.source.is_server_actions or bool(_SERVER_ACTION.search(code))
        self.params = self._parameters()
        for i, name in enumerate(self.params):
            self.names[name] = Value(f"param:{i}", "param", param=i)
        if seed:
            self.names.update(seed)

    def _parameters(self) -> list[str]:
        found = _PARAMETERS.search(self.source.bare, self.start, min(self.end, self.start + 500))
        if not found:
            return []
        names = []
        for text in argument_texts(self.source, found.start(1)):
            name = re.match(r"(?:\.\.\.)?(" + _NAME + ")", text)
            names.append(name[1] if name else "")
        return names

    # --- Reading the function ---

    def run(self, sinks=()) -> Flow:
        bare, start, end = self.source.bare, self.start, self.end
        events = [(m.start(), 0, self._typed, m) for m in _TYPED.finditer(bare, start, end)]
        for pattern, order, handler in (
            (_UNTYPED, 0, self._untyped),
            (_STATE, 2, self._state),
            (_DECLARATION, 1, self._declaration),
            (_ASSIGNMENT, 1, self._assignment),
            (_FOR_OF, 1, self._for_of),
            (_EACH, 1, self._each),
            (_SETTER, 4, self._setter),
            (_IF, 3, self._condition),
            (_ASSERT, 3, self._assert),
            (_CALL, 4, self._call),
            (_RETURN, 4, self._return),
        ):
            events += [(m.start(), order, handler, m) for m in pattern.finditer(bare, start, end)]
        # "file" is a string, so it can only be found in the code with strings.
        code = self.source.code
        events += [(m.start(), 1, self._on_file, m) for m in _ON_FILE.finditer(code, start, end)]
        events += [
            (m.start(), 1, self._parsed, m) for m in _PARSE_CALLBACK.finditer(bare, start, end)
        ]
        events += [(position, 5, self._sink, sink) for position, sink in sinks]
        for position, _, handler, match in sorted(events, key=lambda e: e[:2])[:MAX_EVENTS]:
            handler(position, match)
        return self

    def _return(self, position: int, match: re.Match[str]) -> None:
        end = statement_end(self.source, match.end(), 600)  # they are short
        self.returned |= self.judge(self.source.code[match.end() : end], position)

    def _sink(self, position: int, sink) -> None:
        self.seen[position] = sink.look(self, position)

    def _typed(self, position: int, match: re.Match[str]) -> None:
        name, kind = match[1], match[2]
        kind = {
            "FormData": "form",
            "File[]": "list",
            "Array<File>": "list",
            "FileList": "list",
        }.get(kind, "file")
        param = self.params.index(name) if name in self.params else -1
        self.names[name] = Value(f"typed:{name}", kind, param=param)

    def _untyped(self, position: int, match: re.Match[str]) -> None:
        name = match[1]
        known = self.names.get(name)
        if known is None or known.kind == "param":
            kind = "form" if name == "formData" else "list"
            self.names[name] = Value(f"typed:{name}", kind, param=known.param if known else -1)

    def _state(self, position: int, match: re.Match[str]) -> None:
        self.names[match[1]] = Value(f"state:{match[1]}")

    def _expression(self, match: re.Match[str]) -> tuple[str, int]:
        end = statement_end(self.source, match.end())
        return self.source.code[match.end() : end], end

    def _declaration(self, position: int, match: re.Match[str]) -> None:
        expression, _ = self._expression(match)
        target = self.source.code[match.start(1) : match.end(1)]
        if target[0] in "{[":
            parts = (
                p.split("=")[0].split(":")[-1].strip(" .\n\t") for p in target[1:-1].split(",")
            )
            targets = [p for p in parts if re.fullmatch(_NAME, p)]
        else:
            targets = [target]
        self._bind(targets, expression, position, is_object=target[0] == "{")

    def _assignment(self, position: int, match: re.Match[str]) -> None:
        expression, _ = self._expression(match)
        self._bind([match[1]], expression, position, keep=True)

    def _bind(self, targets, expression, position, is_object=False, keep=False) -> None:
        value = self.value(expression, position)
        if value and re.search(r"\bas\s{1,9}(?:File|Blob)\b", expression):
            value = replace(value, real=True)
        if value and value.root.startswith("file-formidable") and len(targets) > 1:
            targets = targets[-1:]  # const [fields, files] = await form.parse(req)
        if value and re.search(r"\bas\s{1,9}string\b", expression):
            value = replace(value, kind="text", real=False)
        if value and is_object and value.root.startswith("file-body"):
            value = replace(value, kind="text")  # const { image } = req.body: parsed JSON
        verdict = self.judge(expression, position)
        for name in targets:
            found = value
            if found and is_object and len(targets) > 0:
                if found.kind == "text":  # const { fileType, fileSize } = await request.json()
                    if re.search(r"(?i)size$|^length$", name):
                        found = replace(found, part="size")
                    elif re.search(r"(?i)(?:type|mime)$", name):
                        found = replace(found, part="type")
            if found:
                self.names[name] = found
            elif not keep:
                self.names.pop(name, None)
            if verdict:
                self.verdicts[name] = verdict | self.verdicts.get(
                    name, frozenset() if not keep else verdict
                )
            elif not keep:
                self.verdicts.pop(name, None)

    def _for_of(self, position: int, match: re.Match[str]) -> None:
        end = statement_end(self.source, match.end())
        value = self.value(self.source.code[match.end() : end], position)
        for name in re.findall(_NAME, match[1]):
            if value:
                self.names[name] = replace(value, kind="file", part="")

    def _each(self, position: int, match: re.Match[str]) -> None:
        """files.map((file) => ...): the list's checks and filter apply to each file."""
        # What stands before the dot: `files`, or `(await form).getAll("files")`.
        begins = max(chain_start(self.source, position), position - 200)
        receiver = self.source.code[begins:position]
        value = self.value(receiver, position)
        if value:
            self.names[match[2]] = replace(value, kind="file", part="")

    def _parsed(self, position: int, match: re.Match[str]) -> None:
        """form.parse(req, (error, fields, files) => ...)"""
        self.names[match[1]] = Value(f"file-formidable:{position}")

    def _on_file(self, position: int, match: re.Match[str]) -> None:
        """busboy.on("file", (field, stream, info) => ...)"""
        names = [n.strip() for n in match[1].split(",")]
        if len(names) > 1 and re.fullmatch(_NAME, names[1]):
            self.names[names[1]] = Value(f"stream:{position}")

    def _setter(self, position: int, match: re.Match[str]) -> None:
        """setFile(event.target.files[0]) puts the file into `file`."""
        texts = argument_texts(self.source, match.end() - 1)
        value = self.value(texts[0], position) if texts else None
        if value:
            self.names[match[1][0].lower() + match[1][1:]] = value

    def _condition(self, position: int, match: re.Match[str]) -> None:
        source = self.source
        opener = match.end() - 1
        close = source.pairs.get(opener)
        if close is None or close - opener > LONGEST:
            return
        condition = source.code[opener + 1 : close]
        found = self.judge(f"switch {condition}" if match[1] == "switch" else condition, position)
        if not found:
            return
        outer = block_end(source, position, self.start, self.end)
        body = close + 1
        while body < len(source.bare) and source.bare[body] in " \t\r\n":
            body += 1
        if body < len(source.bare) and source.bare[body] == "{" and body in source.pairs:
            body_end = source.pairs[body]
        else:
            body_end = statement_end(source, body) + 1
        inside = source.bare[body:body_end]
        other = re.compile(r"\s{0,99}else\b").match(source.bare, body_end + 1)
        leaves = match[1] == "switch" or _EXIT.search(inside) or _THROW.search(inside)
        throws = bool(_THROW.search(inside))
        for root, flag in found:
            if leaves or other:
                self.checks.append(Check(root, flag, body_end, outer, throws))
            self.checks.append(Check(root, flag, body, body_end, throws))

    def _assert(self, position: int, match: re.Match[str]) -> None:
        texts = argument_texts(self.source, match.start(1))
        if texts:
            outer = block_end(self.source, position, self.start, self.end)
            for root, flag in self.judge(texts[0], position):
                self.checks.append(Check(root, flag, position, outer, True))

    def _call(self, position: int, match: re.Match[str]) -> None:
        """A call on its own line: a helper that throws, or a schema's .parse()."""
        name, method = match[1], match[2]
        if name in _KEYWORDS:
            return
        outer = block_end(self.source, position, self.start, self.end)
        throws, returns = self.summary(
            name, method, argument_texts(self.source, match.start(3)), position
        )
        for root, flag in throws:
            self.checks.append(Check(root, flag, position, outer, True))
        before = self.source.bare[max(0, position - 30) : position].rstrip()
        if before.endswith("return"):
            self.returned |= returns
            for text in argument_texts(self.source, match.start(3)):
                self.returned |= self.judge(text, position)

    # --- What an expression is ---

    def value(self, expression: str, position: int, depth: int = 0) -> Value | None:
        """The file (or fact about a file) that this expression stands for, if any."""
        if depth > 6 or len(expression) > LONGEST:
            return None
        text = expression.strip()
        text = re.sub(r"^(?:(?:await|return|void|yield)\s{1,9}|\.\.\.|!{1,3})+", "", text)
        text = re.sub(r"\s{1,9}(?:as|satisfies)\s{1,9}[\w.\[\]<> |]{1,60}$", "", text)
        if text.startswith("(") and _wrapped(text):
            return self.value(text[1:-1], position, depth + 1)
        # (await request.formData()).get("file")
        if found := _INLINE_FORM.match(text):
            kind = "list" if found[1] == "getAll" else "file"
            return Value(f"form:inline.{found[2]}", kind, real=False)
        if text.startswith("`"):  # `data:image/png;base64,${base64}`
            inside = re.findall(r"\$\{([^{}]{0,200})\}", text)[:6]
            values = (self.value(part, position, depth + 1) for part in inside)
            return next((v for v in values if v and not v.part), None)
        for pattern, kind in _SOURCES:
            if pattern.match(text):
                root = f"{kind}:{position}"
                return Value(root, "text" if kind == "json" else kind.split("-")[0])
        if text.startswith("[") and text.endswith("]"):
            return self.value(text[1:-1].split(",")[0], position, depth + 1)
        if found := re.match(r"(?:Buffer\.from|decode|atob)\s{0,9}\(", text):
            first = _first_argument(text, found.end())
            value = self.value(first, position, depth + 1)
            if value and ("base64" in text or text.startswith(("decode", "atob"))):
                # Text from a request that is turned into bytes is a file.
                return replace(value, kind="file", part="", real=True)
            return value if value and value.kind != "text" else None
        if found := re.match(r"(?:await\s{1,9})?sharp\s{0,9}\(", text):
            value = self.value(_first_argument(text, found.end()), position, depth + 1)
            if value and re.search(r"\.(?:toBuffer|toFile|webp|png|jpe?g|avif|toFormat)\(", text):
                # Saved again as a picture, so the bytes are a picture whatever came in.
                return replace(value, part="", flags=value.flags | {TYPE, CONTENT})
            return value
        if found := _FILTER.match(text):  # files.filter((f) => f.size < MAX && ...)
            value = self.value(found[1], position, depth + 1)
            if value:
                before = self.names.get(found[2])
                self.names[found[2]] = replace(value, kind="file", part="")
                passed = {
                    f for r, f in self.judge(text[found.end() :], position) if r == value.root
                }
                self.names.pop(found[2])
                if before:
                    self.names[found[2]] = before
                return replace(value, flags=value.flags | passed)
        if found := _HANDS_ON.match(text):
            inner = _first_argument(text, found.end()).lstrip("[")
            if found := self.value(inner, position, depth + 1):
                return found
        if found := re.match(r"(?:path\.)?(extname|basename)\s{0,9}\(", text):
            value = self.value(_first_argument(text, found.end()), position, depth + 1)
            return (
                replace(value, part="ext" if found[1] == "extname" else "name") if value else None
            )
        if re.match(r"String\s{0,9}\(", text):
            value = self.value(text[text.index("(") + 1 : -1], position, depth + 1)
            return replace(value, kind="text", real=False) if value else None
        if re.match(r"(?:JSON\.|Number\(|parseInt\(|Boolean\()", text):
            return None
        if found := self._reference(text, position):
            return found
        if call := re.match(r"(?:new\s{1,9})?([\w$]{1,60})((?:\.[\w$]{1,60}){0,3})\s{0,9}\(", text):
            return self._call_value(call, text, position, depth)
        parts = re.split(r"\?\?|\|\||&&|\s\?\s|\s:\s", text)
        if len(parts) > 1:
            for part in parts[:6]:
                if found := self.value(part, position, depth + 1):
                    return found
        return None

    def _call_value(self, call, text: str, position: int, depth: int) -> Value | None:
        """A helper of this repo, or a schema, gives back what it got."""
        name, rest = call[1], call[2].lstrip(".")
        inside = text[call.end() : text.rfind(")")]
        values = [self.value(part, position, depth + 1) for part in _split(inside)[:6]]
        value = next((v for v in values if v), None)
        if value is None:
            return None
        declared = self._declared(name)
        if declared is None or (
            rest and rest not in ("parse", "safeParse", "parseAsync", "safeParseAsync")
        ):
            return None
        throws, _ = self.summary(name, rest.removesuffix("Async") or None, _split(inside), position)
        flags = value.flags | {flag for root, flag in throws if root == value.root}
        kind = "file" if value.kind == "form" else value.kind
        return replace(value, kind=kind, part="", flags=flags)

    def _reference(self, text: str, position: int) -> Value | None:
        """A name, and what follows it: file, file.name, files[0], form.get("photo")."""
        found = re.match(r"(" + _NAME + r")!?((?:\??\.[\w$]{1,60}|\[[^\[\]]{0,60}\])?)", text)
        if not found or found[1] not in self.names:
            return None
        value, rest = self.names[found[1]], text[found.end() :]
        member = found[2].lstrip("?").lstrip(".")
        if value.kind == "form":
            if member in ("get", "getAll"):
                key = re.match(r"\s{0,9}\(([^()]{0,80})\)", rest)
                root = f"{value.root}.{key[1] if key else position}"
                kind = "list" if member == "getAll" else "file"
                return Value(root, kind, param=value.param, real=False)
            return value if not member else None
        while member:
            if member in ("name", "originalname", "originalFilename"):
                if re.search(r"(?:split\([^)]{0,9}\)|slice\(|substring\(|match\()", rest):
                    return replace(value, part="ext")
                return replace(value, part="name")
            if member in ("type", "mimetype", "mimeType", "contentType"):
                if value.kind in ("text", "param") and member == "contentType":
                    return replace(value, part="type")
                return None if value.part else replace(value, part="type")
            if member in ("size", "byteLength"):
                return replace(value, part="size")
            if member == "length":
                return None if value.kind == "list" else replace(value, part="size")
            if member in ("get", "getAll", "has", "includes", "startsWith", "endsWith", "match"):
                break
            follow = re.match(r"(\??\.[\w$]{1,60}|\[[^\[\]]{0,60}\]|!|\?)", rest)
            if not follow:
                break
            member = follow[1].lstrip("?").lstrip(".") if follow[1][0] in "?." else ""
            rest = rest[follow.end() :]
        if rest.lstrip().startswith(("===", "!==", "==", "!=", "<", ">")):
            return None  # a comparison is an answer, not the file
        return value

    # --- What a condition or an answer says about a file ---

    def judge(self, expression: str, position: int) -> frozenset[tuple[str, str]]:
        """Which (file, flag) pairs this expression checks."""
        if len(expression) > LONGEST:
            return frozenset()
        found: set[tuple[str, str]] = set()
        code = without_strings(expression)
        for name in set(re.findall(r"(?<![\w$.])" + _NAME, code)):
            found |= self.verdicts.get(name, frozenset())
            value = self.names.get(name)
            if value:
                found |= {
                    (value.root, flag) for flag in self._checked(name, value, expression, code)
                }
        for call in list(_CALL.finditer(code))[:20]:
            if call[1] not in _KEYWORDS:
                texts = _split(_first_call(expression, call[1]))
                throws, returns = self.summary(call[1], call[2], texts, position)
                found |= throws | returns
        return frozenset(found)

    def _checked(self, name: str, value: Value, expression: str, code: str) -> set[str]:
        word = rf"(?<![\w$.]){re.escape(name)}(?![\w$])"
        member = r"(?:\??\.[\w$]{1,60}|\[[^\[\]]{0,60}\]|!){0,4}?"
        flags: set[str] = set()
        # Size: compared with a limit. "size > 0" or "=== 0" only asks if there is a file.
        size = word + (
            r"" if value.part == "size" else member + r"\??\.(?:size|byteLength|length)\b"
        )
        if value.part == "size" or value.kind != "list" or ".size" in code:
            limit = r"(?!\s{0,9}0(?![\d_.]))"
            after = rf"{size}[^&|;,?{{}}]{{0,60}}?(?<![=-])[<>]=?{limit}"
            before = rf"(?<![\w.])(?!0\s)[\w.\]\)]{{1,60}}\s{{0,9}}(?<![=-])[<>]=?\s{{0,9}}{size}"
            if re.search(after, code) or re.search(before, code):
                flags.add(SIZE)
        kind = word + (
            r"" if value.part == "type" else member + r"\??\.(?:type|mimetype|mimeType)\b"
        )
        compared = (
            rf"{kind}\s{{0,9}}(?:[!=]==?|in\b|\.(?:startsWith|match|endsWith|includes)\()"
            rf"|[!=]==?\s{{0,9}}{kind}"
            rf"|\.(?:includes|indexOf|has|test|hasOwnProperty)\(\s{{0,9}}{kind}"
            rf"|[\w$\]\)]\[\s{{0,9}}{kind}|\bswitch\b.{{0,9}}{kind}|\.(?:some|every|find)\(.{{0,80}}{kind}"
        )
        if re.search(compared, code):
            flags |= self._allowed_types(expression)
        ending = word + (
            r"" if value.part == "ext" else member + r"\.(?:name|originalname|originalFilename)\b"
        )
        if value.part == "ext":
            if re.search(
                rf"(?:includes|has|indexOf|test)\(\s{{0,9}}{word}|{word}\s{{0,9}}[!=]==?|\[\s{{0,9}}{word}",
                code,
            ):
                flags.add(ENDING)
        elif re.search(
            rf"{ending}[^;&|]{{0,80}}?\.(?:endsWith|match)\(|\.test\(\s{{0,9}}{ending}", code
        ):
            flags.add(ENDING)
        if value.kind in ("text", "param") and re.search(
            rf"{word}[\w.?]{{0,40}}\.(?:startsWith|match)\(|\.test\(\s{{0,9}}{word}", code
        ):
            if re.search(r"data:|image|pdf|video|audio", expression):
                flags.add(TYPE)
        # The first bytes of the file: buffer[0] !== 0x89, or buffer.toString("hex", 0, 4).
        read = r"\[\d|\.(?:subarray|readUInt\w{0,9})\(|\.slice\(0\b|\.toString\(\"\""
        first_bytes = rf"{word}\s{{0,9}}(?:{read})"
        if value.part == "" and re.search(first_bytes, code):
            if re.search(r"0x|[\"']hex[\"']|PNG|%PDF|GIF8", expression):
                flags |= {TYPE, CONTENT}
        return flags

    def _allowed_types(self, expression: str) -> set[str]:
        """A type check, and whether it lets SVG (which can hold scripts) through."""
        text = expression
        for name in re.findall(
            r"\b([A-Z_a-z]\w{1,40})(?=\.(?:includes|has|indexOf)\(|\[)", expression
        )[:4]:
            found = re.search(
                rf"\b{name}\b[^=\n]{{0,80}}=\s{{0,9}}([^;]{{0,400}})", self.source.code
            )
            text += found[1] if found else ""
        allows = "svg" in text.lower() and "!==" not in expression and "!= " not in expression
        allows |= bool(re.search(r"startsWith\(\s{0,9}[\"'`]image/?[\"'`]", expression))
        return {TYPE, SVG} if allows else {TYPE}

    # --- Helpers and schemas ---

    def _declared(self, name: str):
        found = find_declaration(self.repo, self.path, name)
        return found if found and is_code(found[0]) else None

    def summary(self, name, method, texts, position):
        """What a call checks: (flags that it enforces by throwing, flags in what it returns)."""
        nothing: frozenset[tuple[str, str]] = frozenset()
        if name in ("Buffer", "JSON", "Math", "Number", "String", "Date", "Array", "Object"):
            return nothing, nothing
        values = [self.value(text, position) if len(text) < 300 else None for text in texts[:6]]
        for i, text in enumerate(texts[:6]):  # parse({ file, name })
            if values[i] is None and text.startswith("{"):
                parts = [p.split(":")[-1] for p in text[1:-1].split(",")[:6]]
                values[i] = next(filter(None, (self.value(p, position) for p in parts)), None)
            elif values[i] is None and "fromEntries" in text:
                values[i] = next(
                    filter(None, (self.value(n, position) for n in re.findall(_NAME, text))), None
                )
        if not any(values):
            return nothing, nothing
        roots = [v.root if v else "" for v in values]
        if _LOOKS_INSIDE.match(name):
            return nothing, frozenset((r, f) for r in roots if r for f in (TYPE, CONTENT))
        declared = self._declared(name) if self.depth < MAX_DEPTH else None
        if declared is None:
            imported = name in parse(self.repo.files[self.path]).imports
            if _SOUNDS_LIKE_A_CHECK.match(name) and not method:
                return frozenset((r, ELSEWHERE) for r in roots if r), nothing
            if method and imported:  # a schema from a file that BREAK did not read
                return nothing, frozenset((r, ELSEWHERE) for r in roots if r)
            return nothing, nothing
        path, piece = declared
        text = parse(self.repo.files[path]).code[piece.start : piece.end]
        if re.search(r"\bz\s{0,9}\.", text):
            flags = self._schema(path, text)
            found = frozenset((r, f) for r in roots if r for f in flags)
            if method == "safeParse":
                return nothing, found
            return (found, nothing) if method == "parse" else (nothing, nothing)
        if method or (path == self.path and piece.start == self.start):
            return nothing, nothing
        throws, returns = set(), set()
        for i, root in enumerate(roots):
            if root:
                inner_throws, inner_returns = self._helper(path, piece, i, values[i])
                throws |= {(root, f) for f in inner_throws}
                returns |= {(root, f) for f in inner_returns}
        return frozenset(throws), frozenset(returns)

    def _helper(self, path, piece, index, value) -> tuple[set[str], set[str]]:
        key = (path, piece.start, index, value.kind, value.part)
        if key not in self.memo:
            self.memo[key] = (set(), set())  # a function that calls itself finds nothing
            flow = Flow(self.repo, path, piece.start, piece.end, self.depth + 1, memo=self.memo)
            if index < len(flow.params) and flow.params[index]:
                name = flow.params[index]
                flow.names[name] = Value("this", value.kind, value.part)
                # An untyped parameter keeps what the caller gave.
                flow.run()
                throws = {
                    c.flag for c in flow.checks if c.root in ("this", f"typed:{name}") and c.throws
                }
                returns = {c.flag for c in flow.checks if c.root in ("this", f"typed:{name}")}
                returns |= {f for r, f in flow.returned if r in ("this", f"typed:{name}")}
                self.memo[key] = (throws, returns - throws)
        return self.memo[key]

    def _schema(self, path: str, text: str) -> set[str]:
        """What a zod schema limits, including other schemas that it is built from."""
        source = parse(self.repo.files[path])
        for name in set(re.findall(r"(?<![\w.$])(" + _NAME + r")(?![\w$])", text[:2000])):
            piece = source.by_name.get(name)
            if piece and piece.end - piece.start < 2000 and len(text) < 6000:
                text += source.code[piece.start : piece.end]
        flags = set()
        if re.search(
            r"\.size\b[^,\n]{0,40}?<|>=?\s{0,9}\w{0,40}\.size\b|z\s{0,9}\.file\(\)[\s\S]{0,200}?\.max\("
            r"|\w{0,30}(?:[sS]ize|[lL]ength)\w{0,10}\s{0,9}:\s{0,9}z[\s\S]{0,80}?\.max\(",
            text,
        ):
            flags.add(SIZE)
        if re.search(
            r"\.type\b|\.mime\(|\w{0,30}(?:[tT]ype|mime)\w{0,10}\s{0,9}:\s{0,9}z\s{0,9}\.(?:enum|literal)\(",
            text,
        ):
            flags.add(TYPE)
            if "svg" in text.lower() or re.search(r"startsWith\(\s{0,9}[\"']image/", text):
                flags.add(SVG)
        return flags

    # --- Asking what is known at a place ---

    def flags_at(self, value: Value | None, position: int) -> frozenset[str]:
        """Every flag that protects this file (or, with None, anything) at this position."""
        here = {
            c.flag
            for c in self.checks
            if c.start <= position <= c.end and (value is None or c.root == value.root)
        }
        return frozenset(here) | (value.flags if value else NOTHING)


# Where a file comes from. The names say what kind of value it is.
_SOURCES = (
    # formidable: form.parse(req), or formidable({...}).parse(req).
    (
        re.compile(
            r"[\s\S]{0,600}?(?:formidable|[fF]orm)\b[\s\S]{0,600}?\.parse\(\s{0,9}(?:req|request)\b"
        ),
        "file-formidable",
    ),
    (re.compile(r"(?:[\w$.]{1,60}\.formData\(\)|new\s{1,9}FormData\()"), "form"),
    (re.compile(r"(?:req|request)\.(?:arrayBuffer|blob)\(\)"), "file-body"),
    (re.compile(r"(?:req|request)\.body!?(?![\w$.\[?])"), "file-body"),
    (re.compile(r"(?:req|request)\??\.files?\b"), "file-multer"),
    (re.compile(r"(?:req|request)(?:\.json\(\)|\.body\b|\.text\(\))"), "json"),
    (
        re.compile(
            r"[\w$.?!\[\]]{0,80}?(?:target|currentTarget|dataTransfer|current|input|Input|Ref)\??!?"
            r"\.files\b(?!\.length)"
        ),
        "file",
    ),
)


_FILTER = re.compile(
    r"([\w$.]{1,60})\.filter\(\s{0,9}\(?\s{0,9}([A-Za-z_$][\w$]{0,40})[^=()]{0,60}\)?\s{0,9}=>"
)
_INLINE_FORM = re.compile(
    r"\(\s{0,9}await\s{1,9}[\w$.]{1,60}\.formData\(\)\s{0,9}\)\s{0,9}\.(get|getAll)\(([^()]{0,80})\)"
)


def _wrapped(text: str) -> bool:
    """Is the whole text inside one pair of brackets, unlike `(a).get(b)`?"""
    depth = 0
    for i, char in enumerate(text):
        depth += (char == "(") - (char == ")")
        if depth == 0:
            return i == len(text) - 1
    return False


def _first_argument(text: str, start: int) -> str:
    """The first argument of a call whose "(" ends just before `start`."""
    parts = _split(text[start:])
    return parts[0] if parts else ""


def _first_call(expression: str, name: str) -> str:
    found = re.search(rf"(?<![\w$]){re.escape(name)}(?:\.\w{{1,20}})?\s{{0,9}}\(", expression)
    if not found:
        return ""
    parts = _split(expression[found.end() :])
    return ", ".join(parts)


def _split(text: str) -> list[str]:
    """Split at the commas that are not inside brackets; stop where the call closes."""
    parts, depth, start, end = [], 0, 0, min(len(text), LONGEST)
    for i in range(end):
        char = text[i]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                end = i
                break
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:end])
    return [p.strip() for p in parts if p.strip()]
