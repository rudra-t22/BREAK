"""Threat 11: BREAK looks into a cleaning function instead of trusting its name.

What seems to be escaped is a question. A value that is shown as it is stays a certain mistake.
Nothing of it may hide a finding: see test_proofs_hide_nothing.py.
"""

import time
from pathlib import Path

import pytest

from breaksec.checks._seen import seen, with_what_was_seen
from breaksec.checks.input import t11_escaped
from breaksec.models import Finding, Label, Repo

ESC = """const esc = (s) => String(s)
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
"""
SHOW = "export function show(box, posts) {{\n{}\n}}\n"


def asks(code: str, **others: str) -> bool:
    """Does the check say that the HTML in this file seems to be escaped?"""
    files = {"src/show.js": code} | {f"src/{name}.js": text for name, text in others.items()}
    return bool(t11_escaped.check(Repo(Path(), files)))


@pytest.mark.parametrize(
    "body",
    [
        "box.innerHTML = `<p>${esc(posts[0].text)}</p>`;",
        "box.innerHTML = '<p title=\"' + esc(posts[0].text) + '\">' + posts.length + '</p>';",
        "box.innerHTML = posts.map((p) => `<p>${esc(p.text)}</p>`).join('');",
        "const rows = [];\nposts.forEach((p) => rows.push(`<p>${esc(p.text)}</p>`));\n"
        "box.innerHTML = rows.join('');",
        "let html = '';\nfor (const p of posts) {\n  html += `\n<p>\n  ${esc(p.text)}\n</p>`;\n"
        "}\nbox.innerHTML = html;",
        "box.innerHTML = posts.length ? posts.map((p) => esc(p.text)).join('<br>') : 'No posts';",
        "box.innerHTML = posts.map((p) => {\n  const text = esc(p.text);\n"
        "  return `<p>${text}</p>`;\n}).join('');",
        "const color = /^#[0-9a-f]{6}$/.test(posts.color) ? posts.color : '#000';\n"
        "box.innerHTML = `<b style='color: ${color}'>Hi</b>`;",
        "box.innerHTML = `<p class=\"${posts.ok ? 'on' : 'off'}\">${esc(posts.text)}</p>`;",
        "  const size = 12;\n  const end = '</p>';\n  "
        "box.innerHTML = `<p style='top: ${size + 2}px'>${esc(posts.a)} (${posts.length})${end}`;",
        "box.innerHTML = `<ul>${posts.map((p) => `<li>${esc(p.a)}</li>`).join('')}</ul>`;",
        "box.innerHTML = `<p>${esc(posts.a || '')} ${posts.b ? `<b>${esc(posts.b)}</b>` : ''}`;",
    ],
)
def test_escaped_html_is_a_question(body: str) -> None:
    assert asks(ESC + SHOW.format(body))


@pytest.mark.parametrize(
    "body",
    [
        "box.innerHTML = `<p>${esc(posts[0].text)} ${posts[0].name}</p>`;".replace("[0]", ""),
        "box.innerHTML = `<p>${posts.text}</p>`; // esc(posts.text)",
        'esc(posts.text);\nbox.innerHTML = "<p>" + posts.text + "</p>";',
        "box.innerHTML = '<p>' + esc(posts.text) + posts.name;",
        "let html = esc(posts.text);\nhtml = posts.text;\nbox.innerHTML = html;",
        "const rows = [esc(posts.a)];\nrows.push(posts.b);\nbox.innerHTML = rows.join('');",
        "box.innerHTML = posts.map(({ a, b }) => `<p>${esc(a)} ${b}</p>`).join('');",
        "box.innerHTML = `\n<p>\n  ${posts.text}\n</p>`;",
        # R9-26: one value is escaped, and the one next to it is not, or nobody knows
        *(
            f"box.innerHTML = `<p>${{esc(posts.a)}} ${{{raw}}}</p>`;"
            for raw in (
                'posts.body || ""',
                "posts.body.trim()",
                'posts["body"]',
                "marked.parse(posts.body)",
                'params.get("q")',
                "posts.ok ? posts.body : ''",
                "`<b>${posts.body}</b>`",
                "posts.list.map((p) => `<b>${p.name}</b>`).join('')",
                "posts.list.join('')",
                "posts.body?.length ? posts.body : ''",
                "title",
                "String(posts.body)",
                "{ a: posts.body }.a",
                "/x/.test(posts.a) ? posts.b : ''",
            )
        ),
        "box.innerHTML = '<p>' + esc(posts.a) + (posts.body || '') + '</p>';",
        "box.innerHTML = '<p>' + esc(posts.a) + posts['body'];",
        "box.innerHTML = esc(posts.a) + render(posts);",
        "let html = esc(posts.a);\nhtml += posts.body.trim();\nbox.innerHTML = html;",
        "let html = esc(posts.a);\nhtml += `${\n  posts.body ?? ''\n}`;\nbox.innerHTML = html;",
        "box.innerHTML = `" + "${esc(posts.a)} " * 400 + "${posts.b}`;",
    ],
)
def test_a_value_as_it_is_stays_a_mistake(body: str) -> None:
    assert not asks(ESC + SHOW.format(body))


@pytest.mark.parametrize(
    "function",
    [
        "function esc(s) { return String(s).replace(/&/g, '&amp;'); }",
        "function esc(s) { return s; } // s.replace(/</g, '&lt;')",
        "function esc(s) { return s.replace(/<script>/g, ''); }",
        "function sanitizeHtml(s) { return s; }\nconst esc = sanitizeHtml;",
        "import { escape as esc } from 'my-escape';",
        "import { get as esc } from 'lodash';",
    ],
)
def test_a_function_that_does_not_escape_changes_nothing(function: str) -> None:
    show = SHOW.format("box.innerHTML = `<p>${esc(posts.text)}</p>`;")
    assert not asks(f"{function}\n{show}")


def test_a_variable_of_another_function_is_another_one() -> None:
    other = "function other() {\n  const title = '<b>';\n  return title;\n}\n"
    show = "function show(box, title, text) {\n  box.innerHTML = esc(text) + title;\n}\n"
    assert not asks(ESC + other + show)
    assert asks(ESC + "const title = '<b>';\n" + show.replace("title, ", ""))


def test_a_function_from_another_file_is_read_too() -> None:
    show = 'import { clean } from "./text";\n' + SHOW.format("box.innerHTML = clean(posts.text);")
    assert asks(show, text="export const clean = (s) => s.replaceAll('<', '&lt;');\n")
    assert not asks(show, text="export const clean = (s) => s.trim();\n")
    assert not asks(show)


def test_a_mark_only_changes_the_finding_about_the_same_code() -> None:
    text = "a.innerHTML = `b`; (c.innerHTML = d); send(x, e.innerHTML = f);"

    def found(code: str, rule: str = "t11.dom-inner-html", label=Label.DETECT_ONLY) -> Finding:
        start = text.index(code)
        place = (start, start + len(code))
        return Finding(f"breaksec.{rule}", "a.js", 1, "Wrong.", "", label, "", "", *place)

    def after(finding: Finding, marked: str, path: str = "a.js") -> Finding:
        start = text.index(marked)
        mark = seen("t11", path, start, start + len(marked), "BREAK saw it.")
        [kept] = with_what_was_seen([mark, finding])
        return kept

    # Semgrep's finding can end before the last backtick.
    question = after(found("a.innerHTML = `b"), ".innerHTML = `b`")
    assert (question.label, question.message) == (Label.MANUAL_CHECK, "Wrong. BREAK saw it.")
    for finding, marked, path in [
        (found("a.innerHTML = `b`"), ".innerHTML = d", "a.js"),
        (found("a.innerHTML = `b`"), ".innerHTML = `b`", "b.js"),
        (found("a.innerHTML = `b`", "t05.unchecked-quantity"), ".innerHTML = `b`", "a.js"),
        (found("send(x, e.innerHTML = f)"), ".innerHTML = f", "a.js"),
        (found("a.innerHTML = `b`", label=Label.MANUAL_CHECK), ".innerHTML = `b`", "a.js"),
    ]:
        assert after(finding, marked, path) == finding


@pytest.mark.parametrize(
    "code",
    [
        "function esc(ab) {\n" + "ab.textContent = s;\n" * 10_000 + "}\nx.innerHTML = esc(b);\n",
        "x.innerHTML = " + "esc(" * 50_000,
        "x.innerHTML = `" + "${a.b" * 40_000,
        "function f() {\n" + "h += `${esc(h)}`; x.innerHTML = h;\n" * 6_000 + "}\n",
        "x.innerHTML = " + "a + " * 50_000 + "b;",
        "h =" + " " * 200_000 + "\nx.innerHTML = h",
        "x.innerHTML = a" + ".b" * 100_000,
    ],
)
def test_hostile_code_is_quick(code: str) -> None:
    start = time.perf_counter()
    asks(ESC + code)
    assert time.perf_counter() - start < 5
