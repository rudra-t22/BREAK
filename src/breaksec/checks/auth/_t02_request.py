"""Which values in a function come from the visitor's request? Used by threats 2 and 8.

Follows simple steps only: `const { id } = await params`, `const body = await req.json()`,
`const orderId = Number(body.orderId)`. A value that went through any other call is not
followed, because it is probably something else, such as a row from the database.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from breaksec.checks.auth._t01_access import assignments, bound_names
from breaksec.checks.auth._t01_code import Piece, Source

# Names that Next.js apps use for request data.
_ALWAYS = {"params", "searchParams", "formData"}
_FROM_REQUEST = re.compile(
    r"^(?:_?req(?:uest)?\.(?:json\(|formData\(|body\b|query\b|nextUrl\b)"
    r"|(?:props|ctx|context)\.(?:params|searchParams|query)\b"
    r"|\w{1,80}\.searchParams\b)"
)
# The start of an expression, without the parts that don't change where a value comes from.
_VALUE = re.compile(
    r"\s*(?:\(\s*)?(?:await\s+)?"
    r"(?:(?:Number|parseInt|String|BigInt|JSON\.parse|Object\.fromEntries)\(\s*)?"
    r"(?:\(\s*)?(?:await\s+)?(?:new URL\([^()]{0,100}\)\.)?"
    r"([A-Za-z_$][\w$.?!]{0,200}\(?)"
    r"(?![^,;)}\n]{0,80}(?:[!=]==?|\s\?\s))"  # `role === "x" ? a : b` picks one of our values
)
_SCHEMA = re.compile(r"\s*(?:await\s+)?([\w.]{1,80})\.(?:parse|safeParse)(?:Async)?\(")
_PARAMETERS = re.compile(r"(?:function\b[^(]{0,100}|=\s*(?:async\s*)?)\(")
_PARAMETER = re.compile(r"(\w+)\s*\??\s*(?=[:,)}=])")
# { params: { id } } in the parameters, as in older versions of Next.js.
_PARAMS_PATTERN = re.compile(r"\b(?:params|searchParams)\s*:\s*\{([^{}]{0,300})\}")
_INLINE_ACTION = re.compile(r"\(([^()]{0,500})\)[^(){}]{0,100}\{\s*[\"']use server[\"']")


class Request:
    """The names in one function that hold request data.

    `keeps_input(schema, names)` says whether a validated value still counts.
    """

    def __init__(
        self, source: Source, piece: Piece, keeps_input: Callable[[str], bool] = lambda _: True
    ) -> None:
        self.source = source
        self.names = set(_ALWAYS)
        self._keeps_input = keeps_input
        self._add_parameters(piece)
        for target, at in assignments(source, piece.start, piece.end):
            if self.has(at):
                self.names.update(bound_names(target))
            else:  # the same name can be used again, for something harmless
                self.names.difference_update(set(bound_names(target)) - _ALWAYS)

    def _add_parameters(self, piece: Piece) -> None:
        code = self.source.code
        start = _PARAMETERS.search(code, piece.start, piece.end)
        if start:
            opener = start.end() - 1
            parameters = code[opener : self.source.pairs.get(opener, opener) + 1]
            for match in _PARAMS_PATTERN.finditer(parameters):
                self.names.update(bound_names(match[1]))
            # Anyone can call a server action with any arguments.
            if self.source.is_server_actions and piece.exported:
                self.names.update(_PARAMETER.findall(parameters))
        for match in _INLINE_ACTION.finditer(code, piece.start, piece.end):
            self.names.update(_PARAMETER.findall(match[1] + ")"))

    def has(self, position: int) -> bool:
        """Does the expression that starts here come from the request?"""
        schema = _SCHEMA.match(self.source.code, position)
        if schema and schema[1] != "JSON":
            if not self._keeps_input(schema[1]):
                return False
            position = schema.end()
        value = _VALUE.match(self.source.code, position)
        if not value:
            return False
        path = value[1].replace("?", "").replace("!", "")
        if _FROM_REQUEST.match(path):
            return True
        # body.id and formData.get("id"), but not some other function: lookup(id).
        is_call = path.endswith("(") and not path.endswith((".get(", ".getAll(", ".toString("))
        return path.rstrip("(").split(".")[0] in self.names and not is_call
