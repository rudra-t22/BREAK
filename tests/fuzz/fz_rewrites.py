"""Write vulnerable code in another way that surely keeps the mistake.

Each function gets one file's text and returns the new text. Line numbers may move, so the
test counts findings per file and threat.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize

SCRIPTS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
CODE = (*SCRIPTS, ".py", ".sql", ".rules")

REGEX_LINE = {
    "js": "const fzQuote = /[\"'`]/g;\n",
    "py": 'fz_quote = "[\\"\'`]"\n',
    "sql": "select '\"`';\n",
    "rules": "// \" ' `\n",
    "env": "# \" ' `\n",
}
COMMENT = {"js": "// it's `here` \"", "py": "# it's `here` \"", "sql": "-- it's `here` \""}
COMMENT["rules"] = COMMENT["js"]
COMMENT["env"] = COMMENT["py"]


def language(path: str) -> str | None:
    name = path.rsplit("/", 1)[-1].lower()
    if name.startswith(".env") or name == ".gitignore":
        return "env"
    for ending, lang in ((SCRIPTS, "js"), (".py", "py"), (".sql", "sql"), (".rules", "rules")):
        if name.endswith(ending) and not name.endswith(".json"):
            return lang
    return None


def _top(text: str, lang: str) -> int:
    """Where a new line may go: after "#!", comments, directives and docstrings."""
    if lang == "py":
        try:
            body = ast.parse(text.lstrip("\ufeff")).body
        except SyntaxError:
            return len(text)
        for node in body:
            doc = isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
            future = isinstance(node, ast.ImportFrom) and node.module == "__future__"
            if not (doc or future):
                first = min([node.lineno, *(d.lineno for d in getattr(node, "decorator_list", []))])
                return sum(map(len, text.splitlines(keepends=True)[: first - 1]))
        return len(text)
    pattern = r"\ufeff?(?:#![^\n]*\n)?(?:\s+|//[^\n]*\n|/\*.*?\*/|([\"'])use [\w ]+\1\s*;?)*"
    return re.match(pattern, text, re.DOTALL).end()


def before(path: str, text: str) -> str:
    lang = language(path)
    if lang is None:
        return text
    at = _top(text, lang)
    return text[:at] + REGEX_LINE[lang] + text[at:]


def after(path: str, text: str) -> str:
    lang = language(path)
    if lang is None:
        return text
    newline = "" if not text or text.endswith("\n") else "\n"
    return text + newline + REGEX_LINE[lang]


def comments(path: str, text: str) -> str:
    """A comment with quotes above statements, where one can surely stand."""
    lang = language(path)
    if lang is None:
        return text
    lines = text.split("\n")
    if lang == "py":
        try:
            tree = ast.parse(text.lstrip("\ufeff"))
        except SyntaxError:
            return text
        starts = {n.lineno - 1 for n in ast.walk(tree) if isinstance(n, ast.stmt)}
        starts -= {d.lineno for n in ast.walk(tree) for d in getattr(n, "decorator_list", [])}
    elif lang == "env":
        starts = set(range(1, len(lines)))
    else:
        starts, ticks = set(), 0
        for i, line in enumerate(lines[:-1]):
            ticks += line.count("`")
            following = lines[i + 1].lstrip()
            safe = following.startswith(("const ", "let ", "await ", "return ", "if (", "create "))
            if line.rstrip().endswith((";", "{")) and safe and ticks % 2 == 0:
                starts.add(i + 1)
    for i in sorted(starts, reverse=True):
        if 0 < i < len(lines):
            indent = re.match(r"[ \t]*", lines[i])[0]
            ending = "\r" if lines[i].endswith("\r") else ""
            lines.insert(i, indent + COMMENT[lang] + ending)
    return "\n".join(lines)


def spaces(path: str, text: str) -> str:
    """Spaces at the ends of lines and blank lines between top-level statements."""
    if language(path) in {None, "env"}:
        return text
    lines = text.split("\n")
    out = []
    for line in lines:
        ending = "\r" if line.endswith("\r") else ""
        line = line.rstrip("\r")
        if line.endswith(("\\", "`")):
            out.append(line + ending)
        else:
            out.append(line + "   " + ending)
        if line.endswith((";", "}")) and line[:1] not in {" ", "\t"}:
            out.append(ending)
    return "\n".join(out)


def crlf(path: str, text: str) -> str:
    if language(path) is None:
        return text
    return text.replace("\r\n", "\n").replace("\n", "\r\n")


def rename(path: str, text: str) -> str:
    """Give local variables a longer name, only where no other meaning can hang on it."""
    lang = language(path)
    if lang == "py":
        return _rename_python(text)
    if lang != "js":
        return text
    for name in sorted(set(re.findall(r"(?m)^[ \t]+(?:const|let) ([a-z]\w*) =", text))):
        uses = list(re.finditer(rf"(?<![\w$]){name}(?![\w$])", text))
        plain = True
        for use in uses:
            left = text[: use.start()].rstrip()[-1:]
            right = text[use.end() :].lstrip()[:1]
            line = text[text.rfind("\n", 0, use.start()) + 1 : use.start()]
            # A property, a key, a short form such as { id } or { a, id }, or inside a string.
            if left == "." or right == ":" or (left in "{," and right in "},"):
                plain = False
            if line.count('"') % 2 or line.count("'") % 2 or "//" in line:
                plain = False
        if plain:
            text = re.sub(rf"(?<![\w$.]){name}(?![\w$])", name + "Value", text)
    return text


def _rename_python(text: str) -> str:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return text
    lines = text.encode().split(b"\n")
    changes = []
    for function in ast.walk(tree):
        if not isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        if any(isinstance(n, ast.Global | ast.Nonlocal) for n in ast.walk(function)):
            continue
        arguments = {a.arg for a in ast.walk(function.args) if isinstance(a, ast.arg)}
        names = [n for n in ast.walk(function) if isinstance(n, ast.Name)]
        local = {n.id for n in names if isinstance(n.ctx, ast.Store)} - arguments
        changes += [(n.lineno, n.col_offset, n.id) for n in names if n.id in local]
    for line, column, name in sorted(set(changes), reverse=True):
        old = lines[line - 1]
        end = column + len(name.encode())
        if old[column:end] == name.encode():
            lines[line - 1] = old[:end] + b"_value" + old[end:]
    new = b"\n".join(lines).decode()
    try:
        ast.parse(new)
    except SyntaxError:
        return text
    return new


def quotes(path: str, text: str) -> str:
    """The other quote sign, for strings that hold no quote and no backslash."""
    lang = language(path)
    if lang == "py":
        try:
            tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
        except (tokenize.TokenError, SyntaxError):
            return text
        lines = text.split("\n")
        for token in reversed(tokens):
            found = re.fullmatch(r"([rbfRBF]{0,2})([\"'])([^\"'\\]*)\2", token.string)
            if token.type == tokenize.STRING and found:
                other = '"' if found[2] == "'" else "'"
                row, column = token.start
                line = lines[row - 1]
                new = found[1] + other + found[3] + other
                lines[row - 1] = line[:column] + new + line[column + len(new) :]
        return "\n".join(lines)
    if lang != "js":
        return text

    # Every string of a line, from left to right, so that the signs are paired as JavaScript
    # pairs them. Lines with anything that could confuse this stay as they are.
    string = re.compile(r""""[^"\n]*"|'[^'\n]*'""")
    lines = text.split("\n")
    for i, line in enumerate(lines):
        rest = string.sub("", line)
        unsure = any(sign in line for sign in ("`", "//", "/*", "\\"))
        if not (unsure or re.search(r"""["'/<>]""", rest)):
            lines[i] = string.sub(_other_quote, line)
    return "\n".join(lines)


def _other_quote(match: re.Match) -> str:
    inside = match[0][1:-1]
    if '"' in inside or "'" in inside:
        return match[0]
    other = '"' if match[0][0] == "'" else "'"
    return other + inside + other


def reorder(path: str, text: str) -> str:
    """Swap two top-level functions that stand next to each other."""
    lang = language(path)
    if lang == "py":
        try:
            body = ast.parse(text).body
        except SyntaxError:
            return text
        spans = [
            (min([n.lineno, *(d.lineno for d in n.decorator_list)]) - 1, n.end_lineno)
            if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
            else None
            for n in body
        ]
        lines = text.split("\n")
    elif lang == "js":
        lines = text.split("\n")
        spans, start = [], None
        for i, line in enumerate(lines):
            if re.match(r"(?:export )?(?:default )?(?:async )?function ", line):
                start = i
            elif start is not None and line.rstrip("\r") == "}":
                spans.append((start, i + 1))
                start = None
    else:
        return text
    for first, second in zip(spans, spans[1:], strict=False):
        if first and second and all(not x.strip() for x in lines[first[1] : second[0]]):
            a, gap, b = (
                lines[first[0] : first[1]],
                lines[first[1] : second[0]],
                lines[second[0] : second[1]],
            )
            return "\n".join(lines[: first[0]] + b + gap + a + lines[second[1] :])
    return text


REWRITES = {
    "line-before": before,
    "line-after": after,
    "comments": comments,
    "spaces": spaces,
    "crlf": crlf,
    "rename": rename,
    "quotes": quotes,
    "reorder": reorder,
}


def rewrite(files: dict[str, str], name: str) -> dict[str, str]:
    """All files of a repo, rewritten. The text stands for bytes (latin-1)."""
    out = {}
    for path, data in files.items():
        try:
            text = data.encode("latin-1").decode("utf-8")
        except UnicodeDecodeError:
            out[path] = data
            continue
        out[path] = REWRITES[name](path, text).encode().decode("latin-1")
    return out
