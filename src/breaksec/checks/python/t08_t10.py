"""Threat 8: users who can make themselves admin. Threat 10: AI prompts and AI answers."""

from __future__ import annotations

import ast
import re

from breaksec.checks.python import _tree as t
from breaksec.models import Finding, Repo

_RIGHTS = re.compile(r"(?i)^(is_admin|is_staff|is_superuser|role|roles|is_premium|credits)$")
_USER = re.compile(r"(?i)user|account|profile|member")
_MODEL_CALL = re.compile(
    r"(completions|messages|responses)\.create$|generate_content$|llm\.invoke$|chain\.invoke$"
)
_RUNS = {"eval", "exec", "os.system", "os.popen"}


def _role_models(trees: list) -> dict[str, set[str]]:
    """Classes (pydantic models) that let the sender set a role or admin flag: their fields."""
    found = {}
    for _, _, tree in trees:
        for node in t.everything(tree):
            if isinstance(node, ast.ClassDef) and any(
                t.dotted(b).endswith("BaseModel") for b in node.bases
            ):
                fields = [t.dotted(i.target) for i in node.body if isinstance(i, ast.AnnAssign)]
                if rights := {f for f in fields if _RIGHTS.match(f)}:
                    found[node.name] = rights
    return found


def _sent(function: t.Function) -> set[str]:
    """Variables that hold something the sender chose."""
    sent: set[str] = set()
    # In a route, every plain value is from the sender. Depends(...) values are not.
    if t.routes(function):
        args = function.args
        defaults = [None] * (len(args.args) - len(args.defaults)) + list(args.defaults)
        for arg, default in zip(args.args, defaults, strict=True):
            made = t.names(arg.annotation) if arg.annotation else set()
            depends = isinstance(default, ast.Call) and t.dotted(default).endswith("Depends")
            injected = made & {"Depends", "Session", "Request"} or arg.arg in ("self", "db")
            if not depends and not injected and "int" not in made:
                sent.add(arg.arg)
    for targets, value in t.assignments(function):
        asks = any(
            isinstance(n, ast.Call)
            and t.dotted(n.func).endswith(("text_input", "text_area", "chat_input", "input"))
            for n in ast.walk(value)
        )
        if asks or (t.passes_on(value, sent) and t.reads_request(value, sent)):
            sent.update(targets)
    return sent


def _columns(trees: list) -> dict[str, set[str]]:
    """Class name -> its role and admin columns."""
    found = {}
    for _, _, tree in trees:
        for node in t.everything(tree):
            if isinstance(node, ast.ClassDef):
                targets = [x for i in node.body for x in getattr(i, "targets", [])]
                targets += [i.target for i in node.body if isinstance(i, ast.AnnAssign)]
                found[node.name] = {t.dotted(x) for x in targets if _RIGHTS.match(t.dotted(x))}
    return found


def _dumped(value: ast.expr, typed: dict[str, str]) -> tuple[str, set[str]] | None:
    """body.model_dump(exclude={"role"}) -> (the model of body, {"role"})."""
    if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Attribute):
        return None
    base = t.dotted(value.func.value)
    if value.func.attr not in ("model_dump", "dict") or base not in typed:
        return None
    exclude = t.keyword(value, "exclude")
    return typed[base], {t.text_of(n) for n in ast.walk(exclude)} if exclude else set()


def _mass_assignment(function: t.Function, sent: set[str], role_models: dict, columns: dict):
    """Lines where the sender's data fills a user, or its admin flag."""
    args = [*function.args.args, *function.args.kwonlyargs]
    typed = {a.arg: t.dotted(a.annotation) for a in args if a.annotation}

    dumps = {}
    for targets, value in t.assignments(function):
        if dump := _dumped(value, typed):
            dumps.update(dict.fromkeys(targets, dump))

    def whole_request(value: ast.expr) -> bool:
        dump = _dumped(value, typed)
        if isinstance(value, ast.Name):
            dump = dumps.get(value.id)
        if dump:  # only the model's own fields, without the excluded ones
            return bool(role_models.get(dump[0], set()) - dump[1])
        base = {n.id for n in ast.walk(value) if isinstance(n, ast.Name)}
        models = {typed[name] for name in base if name in typed}
        if models:  # a pydantic model only passes on the fields that it has
            return bool(models & set(role_models))
        if {"cleaned_data", "validated_data"} & t.names(value):  # a form checked it
            return False
        is_field = isinstance(value, ast.Subscript)
        return not is_field and t.reads_request(value, sent)

    for node in t.walk(function):
        if isinstance(node, ast.Call):
            name = t.dotted(node.func)
            stars = [k.value for k in node.keywords if k.arg is None]
            # role="user" next to **data: ours wins, or Python stops the request.
            fixed = {
                k.arg
                for k in node.keywords
                if k.arg and _RIGHTS.match(k.arg) and isinstance(k.value, ast.Constant)
            }
            safe = fixed and not columns.get(name.split(".")[-1], set()) - fixed
            if _USER.search(name) and not safe and any(map(whole_request, stars)):
                yield node.lineno
            for k in node.keywords:
                if k.arg and _RIGHTS.match(k.arg) and _USER.search(name):
                    if t.reads_request(k.value, sent):
                        yield k.value.lineno
            if name == "setattr" and len(node.args) == 3 and _USER.search(t.dotted(node.args[0])):
                key = node.args[1]
                if isinstance(key, ast.Name) and key.id in sent:
                    allow = any(isinstance(n, ast.In | ast.NotIn) for n in t.walk(function))
                    if not allow:
                        yield node.lineno
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Attribute) and _RIGHTS.match(target.attr):
                    if _USER.search(t.dotted(target)) and t.reads_request(node.value, sent):
                        yield node.lineno
        # for key, value in data.items(): setattr(...) is covered above.


def _system_prompt(function: t.Function, sent: set[str]):
    """Lines where the sender's text becomes part of the AI's instructions."""

    def uses_sent(value: ast.expr) -> bool:
        return t.reads_request(value, sent)

    system_variables = {
        name
        for targets, value in t.assignments(function)
        for name in targets
        if re.search(r"(?i)system|instruction", name) and uses_sent(value)
    }
    for node in t.walk(function):
        if isinstance(node, ast.Dict):
            pairs = {t.text_of(k): v for k, v in zip(node.keys, node.values, strict=True) if k}
            content = pairs.get("content")
            if t.text_of(pairs.get("role")) in ("system", "developer") and content:
                names = {n.id for n in ast.walk(content) if isinstance(n, ast.Name)}
                if uses_sent(content) or names & system_variables:
                    yield content.lineno
        elif isinstance(node, ast.Call):
            for k in node.keywords:
                if k.arg in ("system", "system_instruction", "instructions"):
                    names = {n.id for n in ast.walk(k.value) if isinstance(n, ast.Name)}
                    if uses_sent(k.value) or names & system_variables:
                        yield k.value.lineno


def _runs_answer(function: t.Function):
    """Lines where the AI's answer is run as code, a command or SQL."""
    answers: set[str] = set()

    def from_model(value: ast.expr) -> bool:
        return any(
            (isinstance(n, ast.Name) and n.id in answers)
            or (isinstance(n, ast.Call) and _MODEL_CALL.search(t.dotted(n.func)))
            for n in ast.walk(value)
        )

    for targets, value in t.assignments(function):
        if from_model(value):
            answers.update(targets)
    for node in t.walk(function):
        if isinstance(node, ast.Call) and node.args:
            name = t.dotted(node.func)
            runs = name in _RUNS or name.startswith("subprocess.")
            sql = name.split(".")[-1] in ("execute", "executescript", "text", "read_sql")
            if (runs or sql) and from_model(node.args[0]):
                yield node.lineno


def check(repo: Repo) -> list[Finding]:
    findings = []
    trees = list(t.trees(repo))
    role_models = _role_models(trees)
    columns = _columns(trees)
    for path, _, tree in trees:
        functions = t.functions(tree)
        script = ast.parse("def script(): pass").body[0]  # Streamlit code outside functions
        script.body = [n for n in tree.body if not isinstance(n, t.Function | ast.ClassDef)]
        for function in [*functions, script]:
            sent = _sent(function)
            for line in sorted(set(_mass_assignment(function, sent, role_models, columns))):
                findings.append(
                    t.finding(
                        "t08.python-self-assigned-role", path, line,
                        "A user is created or changed with whatever the sender put in the "
                        "request. Someone can add is_admin or role and make themselves admin.",
                        "Copy only the fields that users may set, one by one, for example "
                        'User(email=data["email"], name=data["name"]). Set role and is_admin '
                        "only on the server.",
                        "CWE-915: Improperly Controlled Modification of Dynamically-Determined "
                        "Object Attributes",
                        "API3:2023 Broken Object Property Level Authorization",
                    )
                )  # fmt: skip
            for line in sorted(set(_system_prompt(function, sent))):
                findings.append(
                    t.finding(
                        "t10.python-prompt-injection", path, line,
                        "Text from a user is put into the AI's instructions (the system prompt). "
                        "Users can rewrite your rules and make the AI reveal or do things.",
                        'Keep the system prompt fixed. Send user text only in a "user" message, '
                        "and don't give the AI data or tools that this user may not have.",
                        "CWE-1427: Improper Neutralization of Input Used for LLM Prompting",
                        "LLM01:2025 Prompt Injection",
                    )
                )  # fmt: skip
            for line in sorted(set(_runs_answer(function))):
                findings.append(
                    t.finding(
                        "t10.python-model-output-run", path, line,
                        "The AI's answer is run as code, a command or a database query. A user "
                        "can talk the AI into writing something that damages your server or data.",
                        "Never run what the model writes. Let it choose from a fixed list of "
                        "actions, and pass values to the database as parameters.",
                        "CWE-94: Improper Control of Generation of Code ('Code Injection')",
                        "LLM01:2025 Prompt Injection",
                    )
                )  # fmt: skip
    return findings
