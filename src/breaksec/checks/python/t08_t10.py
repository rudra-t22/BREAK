"""Threat 8: users who can make themselves admin. Threat 10: AI prompts and AI answers."""

from __future__ import annotations

import ast
import re

from breaksec.checks.python import _tree as t
from breaksec.checks.python._app import App, arguments, read_app
from breaksec.models import Finding, Repo

_RIGHTS = re.compile(r"(?i)^(is_admin|is_staff|is_superuser|role|roles|is_premium|credits)$")
_USER = re.compile(r"(?i)user|account|profile|member")
_MODEL_CALL = re.compile(
    r"(completions|messages|responses)\.create$|generate_content$|llm\.invoke$|chain\.invoke$"
)
# A file needs one of these to give rights to a user, or to talk to an AI and use its answer.
_RIGHTS_WORDS = re.compile(
    r"(?i)is_admin|is_staff|is_superuser|role|is_premium|credits|\*\*|setattr"
)
_AI = re.compile(r"completions|messages\.create|responses\.create|generate_content|\.invoke\(")
_WORDS = re.compile(
    _RIGHTS_WORDS.pattern + "|" + _AI.pattern + r"|BaseModel|Annotated|Depends|403|system"
    r"|instruction|developer|\beval\(|\bexec\(|os\.(system|popen)|subprocess"
)
_RUNS = {"eval", "exec", "os.system", "os.popen"}


_POWERFUL = re.compile(r"(?i)admin|staff|super|moderator|manager|owner|root")


def _harmless_choice(item: ast.AnnAssign, powerful: set[str]) -> bool:
    """role: Literal["student", "tutor"]: only roles that anybody may pick."""
    choices = {t.text_of(n) for n in ast.walk(item.annotation)} - {""}
    if "Literal" not in t.names(item.annotation) or not choices:
        return False
    return not any(_POWERFUL.search(c) or c.lower() in powerful for c in choices)


def _role_models(trees: list, powerful: set[str]) -> dict[str, set[str]]:
    """Classes (pydantic models) that let the sender set a role or admin flag: their fields."""
    found = {}
    for _, _, tree in trees:
        for node in t.everything(tree):
            if isinstance(node, ast.ClassDef) and any(
                t.dotted(b).endswith("BaseModel") for b in node.bases
            ):
                fields = [
                    t.dotted(i.target)
                    for i in node.body
                    if isinstance(i, ast.AnnAssign) and not _harmless_choice(i, powerful)
                ]
                if rights := {f for f in fields if _RIGHTS.match(f)}:
                    found[node.name] = rights
    return found


def _sent(function: t.Function, app: App) -> set[str]:
    """Variables that hold something the sender chose."""
    sent: set[str] = set()
    # In a route, every plain value is from the sender. Depends(...) values are not.
    if t.routes(function):
        given = {parameter for parameter, _ in app.dependencies(function, [])} | {"self", "db"}
        for arg in [*function.args.args, *function.args.kwonlyargs]:
            made = t.names(arg.annotation) if arg.annotation else set()
            if arg.arg not in given and not made & {"Depends", "Session", "Request", "int"}:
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

    def chosen(value: ast.expr) -> bool:
        """A role that the sender picked. A model that only offers harmless roles is fine."""
        if isinstance(value, ast.Attribute) and (model := typed.get(t.dotted(value.value))):
            if model in columns:
                return value.attr in role_models.get(model, set())
        return t.reads_request(value, sent)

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
                    if chosen(k.value):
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
                    if _USER.search(t.dotted(target)) and chosen(node.value):
                        yield node.lineno
        # for key, value in data.items(): setattr(...) is covered above.


def _prompt_helpers(app: App, trees: list) -> dict[int, set[str]]:
    """Functions such as ask(instructions, question): the parameters that end up in the system
    prompt. The mistake is then in the code that calls it."""
    found = {}
    for _, text, tree in trees:
        if not re.search(r"(?i)system|instructions|developer", text):
            continue
        for function in t.functions(tree):
            if not t.routes(function):
                names = t.view_arguments(function)[:10]
                if inside := {n for n in names if any(_system_prompt(function, {n}, {}, app))}:
                    found[id(function)] = inside
    return found


def _system_prompt(function: t.Function, sent: set[str], helpers: dict, app: App):
    """Lines where the sender's text becomes part of the AI's instructions."""

    def uses_sent(value: ast.expr) -> bool:
        return t.reads_request(value, sent)

    system_variables = {
        name
        for targets, value in t.assignments(function)
        for name in targets
        if re.search(r"(?i)system|instruction", name) and uses_sent(value)
    }
    built = {  # prompt = f"... {goal}": there the text goes in
        name: value.lineno
        for targets, value in t.assignments(function)
        for name in targets
        if uses_sent(value) and any(isinstance(n, ast.JoinedStr | ast.Add) for n in ast.walk(value))
    }

    def place(value: ast.expr) -> int:
        return built.get(t.dotted(value), value.lineno)

    for call, _, helper in app.helpers(function) if helpers else ():
        if wanted := helpers.get(id(helper)):
            for name, value in arguments(call, helper):
                if name in wanted and uses_sent(value):
                    yield place(value)
    for node in t.walk(function):
        if isinstance(node, ast.Dict):
            pairs = {t.text_of(k): v for k, v in zip(node.keys, node.values, strict=True) if k}
            content = pairs.get("content")
            if t.text_of(pairs.get("role")) in ("system", "developer") and content:
                names = {n.id for n in ast.walk(content) if isinstance(n, ast.Name)}
                if uses_sent(content) or names & system_variables:
                    yield place(content)
        elif isinstance(node, ast.Call):
            for k in node.keywords:
                if k.arg in ("system", "system_instruction", "instructions"):
                    names = {n.id for n in ast.walk(k.value) if isinstance(n, ast.Name)}
                    if uses_sent(k.value) or names & system_variables:
                        yield place(k.value)


def _answer_helpers(trees: list) -> set[str]:
    """Functions such as ask() that return what the AI wrote."""
    found: set[str] = set()
    for _, _, tree in trees:
        for function in t.functions(tree):
            from_model = _from_model(function, set())
            if any(isinstance(n, ast.Return) and n.value and from_model(n.value)
                   for n in t.walk(function)):  # fmt: skip
                found.add(function.name)
    return found


def _from_model(function: t.Function, helpers: set[str]):
    """A test: does this value hold the AI's answer?"""
    answers: set[str] = set()

    def from_model(value: ast.expr) -> bool:
        return any(
            (isinstance(n, ast.Name) and n.id in answers)
            or (isinstance(n, ast.Call) and _MODEL_CALL.search(t.dotted(n.func)))
            or (isinstance(n, ast.Call) and t.dotted(n.func).split(".")[-1] in helpers)
            for n in ast.walk(value)
        )

    for targets, value in t.assignments(function):
        if from_model(value):
            answers.update(targets)
    return from_model


def _runs_answer(function: t.Function, helpers: set[str]):
    """Lines where the AI's answer is run as code, a command or SQL."""
    from_model = _from_model(function, helpers)
    for node in t.walk(function):
        if isinstance(node, ast.Call) and node.args:
            name = t.dotted(node.func)
            runs = name in _RUNS or name.startswith("subprocess.")
            sql = name.split(".")[-1] in ("execute", "executescript", "text", "read_sql")
            if (runs or sql) and from_model(node.args[0]):
                yield node.lineno


def check(repo: Repo) -> list[Finding]:
    findings = []
    trees = list(t.trees(repo, _WORDS))
    has_ai = any(_AI.search(text) for _, text, _ in trees)
    app = read_app(tuple(trees))
    role_models = _role_models(trees, app.role_words())
    prompting = _prompt_helpers(app, trees) if has_ai else {}
    answering = _answer_helpers(trees) if has_ai else set()
    columns = _columns(trees)
    for path, text, tree in trees:
        if not has_ai and not _RIGHTS_WORDS.search(text):
            continue
        functions = t.functions(tree)
        for function in [*functions, t.script(tree)]:
            sent = _sent(function, app)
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
            if not has_ai:
                continue
            for line in sorted(set(_system_prompt(function, sent, prompting, app))):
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
            for line in sorted(set(_runs_answer(function, answering))):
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
