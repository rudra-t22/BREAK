"""Which values in a function come from the visitor's request? Used by threats 1, 2 and 8.

Follows simple steps only: `const { id } = await params`, `const body = await req.json()`,
`const orderId = Number(body.orderId)`. A value that went through any other call is not
followed, because it is probably something else, such as a row from the database.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable

from breaksec.checks.auth._t01_code import INLINE_ACTION, Source, bound_names

# Names that Next.js apps use for request data.
_ALWAYS = {"params", "searchParams", "formData"}
_FROM_REQUEST = re.compile(
    r"^(?:_?req(?:uest)?\.(?:json\(|formData\(|body\b|query\b|params\b|nextUrl\b)"
    r"|(?:c|ctx|context)\.req\.(?:json|param|query|queries|parseBody|formData|valid)\("  # Hono
    r"|(?:props|ctx|context)\.(?:params|searchParams|query)\b"
    r"|\w{1,80}\.searchParams\b|(?:React\.)?useState\b)"  # a form in the browser
)
# Also chosen by the visitor. Supabase lets users change their own user_metadata.
_FAKEABLE = re.compile(
    r"^(?:_?req(?:uest)?\.(?:cookies|headers)\b|(?:c|ctx|context)\.req\.header\(|(?:cookies|headers|getCookie)\("
    r"|(?:window\.)?(?:local|session)Storage\b)|\.(?:user_metadata|unsafeMetadata)\b"
)
# The start of an expression, without the parts that don't change where a value comes from.
# Decoding a login token doesn't check its signature.
_VALUE = re.compile(
    r"\s*(?:\(\s*)?(?:await\s+)?(?:(?:Number|parseInt|String|BigInt|JSON\.parse"
    r"|Object\.fromEntries|jwtDecode|jwt_decode|decodeJwt|jwt\.decode)(?:<\w+>)?\(\s*)?"
    r"(?:\(\s*)?(?:await\s+)?(?:new URL\([^()]{0,100}\)\.)?([A-Za-z_$][\w$.?!]{0,200}\(?)"
)
# `role === "x" ? a : b` picks one of our own values.
_COMPARED = re.compile(r"(?:(?<=\()[^,;{}\n]{0,80}\))?[^,;)}\n]{0,80}(?:[!=]==?|\s\?\s)")
_READS = (".get(", ".getAll(", ".getItem(", ".toString(")
_SCHEMA = re.compile(r"\s*(?:await\s+)?(?!JSON)([\w.]{1,80})\.(?:parse|safeParse)(?:Async)?\(")
_ASSIGN = re.compile(
    r"\b(?:const|let|var)\s+(\w{1,80}|\{(?:[^{}]|\{[^{}]{0,200}\}){0,500}\}|\[[^\[\]]{0,200}\])"
    r"(?:\s?:[^=\n;]{0,200})?\s?=(?![=>])\s*"
)
_PARAMETERS = re.compile(r"(?:function\b[^(]{0,100}|=\s*(?:async\s*)?)\(")
_PARAMETER = re.compile(r"\b(\w++)\s*+(?:\?\s*+)?(?=[:,)}=])")
# { params: { id } } in the parameters, as in older versions of Next.js.
_PARAMS_PATTERN = re.compile(r"\b(?:params|searchParams)\s*:\s*\{([^{}]{0,300})\}")
# TanStack Start: createServerFn().validator(Schema).handler(async ({ data, context }) => ...)
_HANDLER = re.compile(r"\.handler\(\s*(?:async\s*)?\(\s*\{([^()]{0,300})\}")
_VALIDATOR = re.compile(r"\.(?:inputValidator|validator)\(\s*(?:zodValidator\(\s*)?(z\.|\w{1,80})")
# Hono: app.put("/", zValidator("json", Schema), (c) => ... c.req.valid("json"))
_CHECKED_BY = re.compile(r"Validator\(\s*[\"'](\w{1,20})[\"']\s*,\s*(z\.|\w{1,80})")
_VALID = re.compile(r"\s*(?:\(\s*)?(?:await\s+)?\w{1,10}\.req\.valid\(\s*[\"'](\w{1,20})[\"']")
_FROM_SERVER = {"context", "signal", "method", "serverFnMeta"}


class Request:
    """The names in one function that hold request data, and where each name gets its value."""

    def __init__(
        self,
        source: Source,
        start: int,
        end: int,
        keeps_input: Callable[[str], bool] = lambda schema: True,  # after schema.parse(input)
        fakeable: bool = False,  # follow cookies, headers and user_metadata too
        given: Iterable[str] = (),  # parameters that the caller fills with request data
    ) -> None:
        self.source = source
        self.names = {*_ALWAYS, *given}
        self.values: dict[str, int] = {}
        # (what is on the left, where the right side starts) for each const, let and var
        self.assigned = [(m[1], m.end()) for m in _ASSIGN.finditer(source.code, start, end)]
        self._keeps_input = keeps_input
        self._fakeable = fakeable
        self._add_parameters(start, end)
        for target, at in self.assigned:
            names = bound_names(target)
            self.values.update(dict.fromkeys(names, at))
            if self.has(at):
                self.names.update(names)
            else:  # the same name can be used again, for something harmless
                self.names.difference_update(set(names) - _ALWAYS)

    def _add_parameters(self, start: int, end: int) -> None:
        code = self.source.code
        first = _PARAMETERS.search(code, start, end)
        if first:
            opener = first.end() - 1
            parameters = code[opener : self.source.pairs.get(opener, opener) + 1]
            for match in _PARAMS_PATTERN.finditer(parameters):
                self.names.update(bound_names(match[1]))
            # Anyone can call a server action with any arguments.
            if self.source.is_server_actions and code.startswith("export", start):
                self.names.update(_PARAMETER.findall(parameters))
        for match in INLINE_ACTION.finditer(code, start, end):
            self.names.update(_PARAMETER.findall(match[1]))
        handler = _HANDLER.search(code, start, end)
        if handler and "createServerFn" in code[start:end]:
            schema = _VALIDATOR.search(code, start, handler.start())
            # `z.object({ name: ... })` right here, or the name of a schema
            inline = schema and schema[1] == "z."
            text = code[schema.start(1) : handler.start()] if inline else schema and schema[1]
            is_function = schema and code[schema.end() :].lstrip()[:2] == "=>"  # d => d
            if not schema or is_function or self._keeps_input(text):
                self.names.update(set(bound_names(handler[1])) - _FROM_SERVER)

    def has(self, position: int) -> bool:
        """Is the expression that starts here a value from the request?"""
        schema = _SCHEMA.match(self.source.code, position)
        if schema:
            if not self._keeps_input(schema[1]):
                return False
            position = schema.end()
        if (valid := _VALID.match(self.source.code, position)) and self._checked(valid):
            return False
        value = _VALUE.match(self.source.code, position)
        compared = value and _COMPARED.match(self.source.code, value.end())
        return not compared and self.follows(position)

    def follows(self, position: int) -> bool:
        """The same, but the value may be compared with something."""
        value = _VALUE.match(self.source.code, position)
        if not value:
            return False
        path = value[1].replace("?", "").replace("!", "")
        if _FROM_REQUEST.match(path) or (self._fakeable and _FAKEABLE.search(path)):
            return True
        # body.id and formData.get("id"), but not some other function: lookup(id).
        is_call = path.endswith("(") and not path.endswith(_READS)
        return path.rstrip("(").split(".")[0] in self.names and not is_call

    def _checked(self, valid: re.Match[str]) -> bool:
        """Did a schema in front of this Hono handler leave out what the app doesn't expect?"""
        code = self.source.code
        before = _CHECKED_BY.finditer(code, max(valid.start() - 5_000, 0), valid.start())
        schemas = [m for m in before if m[1] == valid[1]]
        if not schemas:
            return False
        last = schemas[-1]
        closer = self.source.pairs.get(code.index("(", last.start()), last.end())
        return not self._keeps_input(code[last.start(2) : closer] if last[2] == "z." else last[2])
