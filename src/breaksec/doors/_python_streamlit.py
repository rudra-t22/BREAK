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
        scripts = {
            path: script
            for path, tree in self.app.trees.items()
            if any(full.split(".")[0] == "streamlit" for full in self.app.imports[path].values())
            if any(map(_calls, (script := t.script(tree)).body))
        }
        imported = {
            self.app.module_file(module, path)
            for path, names in self.app.imports.items()
            for full in names.values()
            for module in (full, full.rpartition(".")[0])
        }
        found, listed = [], []
        mains = [p for p in scripts if "/pages/" not in f"/{p}" and p not in imported]
        for path in mains:
            listed += self._navigation(path, scripts[path])
            name = "/" if len(mains) == 1 else f"/{_title(path)}"
            found.append(self._door(name, path, scripts[path], OPEN))
        # With st.navigation, Streamlit doesn't look into pages/
        pages = [(p, OPEN) for p in scripts if basename(dirname(p)) == "pages"]
        for path, gate in listed or pages:
            if path in scripts:
                found.append(self._door(f"/{_title(path)}", path, scripts[path], gate))
        return found

    def _navigation(self, path: str, script: t.Function) -> list[tuple[str, Gate]]:
        """(file, what is proven before it runs) for each st.Page("orders.py") in the main script"""
        calls = [n for n in ast.walk(self.app.trees[path]) if isinstance(n, ast.Call) and n.args]
        files = [t.text_of(n.args[0]) for n in calls if w.last(n) == "Page"]
        try:
            reached = self.reader.read(path, script, {}, Env(), watch="st.navigation").reached
        except (TooMuchCode, RecursionError):
            reached = [UNSURE]
        gate = either(reached)
        if gate == OPEN and any(map(w.PERSON_KEY.search, t.names(script))):
            gate = UNSURE  # which pages are in the list may depend on who is asking
        return [(normpath(join(dirname(path), file)), gate) for file in files if file]

    def _door(self, name: str, path: str, script: t.Function, gate: Gate) -> Door:
        self.reader.next_door()
        try:
            story = self.reader.read(path, script)
        except (TooMuchCode, RecursionError):
            gate, story = both(gate, UNSURE), Story()
        inputs = [
            n for n in t.walk(script) if w.last(n) == "text_input" and isinstance(n, ast.Call)
        ]
        if any(re.search(r"(?i)\bcode\b", w.words(n)) for n in inputs) and "stop" in t.names(
            script
        ):
            gate = both(gate, UNSURE)  # it only goes on with the code of an invitation
        line = next(filter(_calls, script.body)).lineno
        return make_door(name, "page", gate, [story], path, line)


def _calls(node: ast.stmt) -> bool:
    used = isinstance(node, ast.Expr | ast.Assign | ast.With | ast.If)
    return used and any(isinstance(n, ast.Call) for n in ast.walk(node))


def _title(path: str) -> str:
    """pages/2_Guest_list.py -> Guest_list"""
    return re.sub(r"^\d+[_\- ]*", "", basename(path).removesuffix(".py"))
