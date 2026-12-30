"""Doors of Streamlit: each script in pages/ is a page, and Streamlit runs it from top to bottom."""

from __future__ import annotations

import ast
import re
from posixpath import basename, dirname, join, normpath

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_words as w
from breaksec.doors._door import Door
from breaksec.doors._python_checks import make_door
from breaksec.doors._python_gate import OPEN, UNSURE, Gate, both, either
from breaksec.doors._python_reader import Env, Reader, Story, TooMuchCode


class Streamlit:
    def __init__(self, reader: Reader) -> None:
        self.reader, self.app = reader, reader.app

    def doors(self) -> list[Door]:
        scripts = {p: s for p, tree in self.app.trees.items() if (s := self._script(p, tree))}
        imported = {
            self.app.module_file(full.rpartition(".")[0], path) or self.app.module_file(full, path)
            for path, names in self.app.imports.items()
            for full in names.values()
        }
        found, listed = [], set()
        mains = [p for p in scripts if "/pages/" not in f"/{p}" and p not in imported]
        for path in mains:
            script = scripts[path]
            pages = self._navigation(path, script)
            for file, gate, title in pages:
                if file in scripts:
                    listed.add(file)
                    found.append(self._door(f"/{title or _title(file)}", file, scripts[file], gate))
                elif isinstance(file, tuple):  # st.Page(function)
                    found.append(self._door(f"/{title or file[1].name}", *file, gate))
            if not pages:
                found.append(
                    self._door("/" if len(mains) == 1 else f"/{_title(path)}", path, script, OPEN)
                )
        if not listed:  # with st.navigation, Streamlit doesn't look into pages/
            for path, script in scripts.items():
                if basename(dirname(path)) == "pages":
                    found.append(self._door(f"/{_title(path)}", path, script, OPEN))
        return found

    def _script(self, path: str, tree: ast.Module) -> t.Function | None:
        """The code outside all functions, if it uses Streamlit or calls something that does."""
        if not any(full.split(".")[0] == "streamlit" for full in self.app.imports[path].values()):
            return None
        script = t.script(tree)
        calls = any(
            isinstance(n, ast.Expr | ast.Assign | ast.With | ast.If) and _calls(n)
            for n in script.body
        )
        return script if calls else None

    def _navigation(self, path: str, script: t.Function) -> list[tuple]:
        """(file, what is proven, title) of each st.Page("orders.py"), in the main script."""
        calls = [
            (f, n)
            for f in [script, *t.functions(self.app.trees[path])]
            for n in t.walk(f)
            if isinstance(n, ast.Call) and re.search(r"(^|\.)Page$", t.dotted(n)) and n.args
        ]
        if not calls:
            return []
        try:
            reached = self.reader.read(path, script, {}, Env(), watch="st.Page").reached
            runs = [n for f, n in calls if f is script]
            gates = reached if len(reached) == len(runs) == len(calls) else [OPEN] * len(calls)
            held = [
                t.dotted(n.targets[0])
                for n in script.body
                if isinstance(n, ast.Assign) and "navigation" in t.names(n.value)
            ]
            run = (
                self.reader.read(path, script, {}, Env(), watch=f"{held[0]}.run").reached
                if held
                else []
            )
            around = either(run)
        except (TooMuchCode, RecursionError):
            gates, around = [UNSURE] * len(calls), OPEN
        # Pages can also be chosen later: if role == "admin": pages += admin_pages
        chosen = any(w.ROLE.search(n) for n in t.names(script))
        found = []
        for (_, call), gate in zip(calls, gates, strict=True):
            title = t.text_of(t.keyword(call, "title"))
            gate = both(around, gate)
            gate = UNSURE if chosen and gate == OPEN else gate
            if file := t.text_of(call.args[0]):
                found.append((normpath(join(dirname(path), file)), gate, title))
            elif there := self.app.find(path, t.dotted(call.args[0])):
                if isinstance(there[1], t.Function):
                    found.append((there, gate, title))
        return found

    def _door(self, name: str, path: str, script: t.Function, gate: Gate) -> Door:
        try:
            story = self.reader.read(path, script)
        except (TooMuchCode, RecursionError):
            gate, story = UNSURE, Story()
        line = script.body[0].lineno if script.name == "script" else script.lineno
        first = next(
            (n.lineno for n in script.body if isinstance(n, ast.Expr | ast.Assign) and _calls(n)),
            line,
        )
        return make_door(
            name, "page", gate, [story], path, first if script.name == "script" else line
        )


def _calls(node: ast.stmt) -> bool:
    return any(isinstance(n, ast.Call) for n in ast.walk(node))


def _title(path: str) -> str:
    """pages/2_Guest_list.py -> Guest_list"""
    return re.sub(r"^\d+[_\- ]*", "", basename(path).removesuffix(".py"))
