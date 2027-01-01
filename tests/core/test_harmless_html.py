"""Threat 11: BREAK reads a cleaning function instead of trusting its name.

Good code stays quiet, and each almost equal version that is still wrong is reported.
"""

from pathlib import Path

import pytest

from breaksec.checks._harmless import harmless, without_harmless
from breaksec.checks.input import t11_escaped
from breaksec.models import Finding, Label, Repo

ESC = """const esc = (s) => String(s)
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
"""
SHOW = "export function show(box, posts) {{\n{}\n}}\n"


def proven(code: str, **others: str) -> bool:
    """Does the check say that the HTML in this file is harmless?"""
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
    ],
)
def test_escaped_html_is_harmless(body: str) -> None:
    assert proven(ESC + SHOW.format(body))


@pytest.mark.parametrize(
    "body",
    [
        "box.innerHTML = `<p>${esc(posts[0].text)} ${posts[0].name}</p>`;",
        "box.innerHTML = `<p>${posts[0].text}</p>`; // esc(posts[0].text)",
        'esc(posts[0].text);\nbox.innerHTML = "<p>" + posts[0].text + "</p>";',
        "const rows = [];\nposts.forEach((p) => rows.push(`<p>${esc(p.text)}</p>`, p.name));\n"
        "box.innerHTML = rows.join('');",
        "const rows = [];\naddRows(rows, posts);\nbox.innerHTML = rows.join('');",
        "const rows = ['<b>'];\nrows[1] = posts[0].text;\nbox.innerHTML = rows.join('');",
        "let html = '';\nhtml = posts[0].text;\nhtml += esc(posts[0].name);\nbox.innerHTML = html;",
        "let html = esc(posts[0].text);\nif (posts[0].rich) html = posts[0].text;\n"
        "box.innerHTML = html;",
        "const text = esc(posts[0].text);\n"
        "box.innerHTML = posts.map((text) => `<p>${text}</p>`).join('');",
        "box.innerHTML = posts.map((p) => {\n  const text = esc(p.text);\n"
        "  if (p.rich) return p.text;\n  return text;\n}).join('');",
        # No escaping helps in these places.
        'box.innerHTML = `<a href="${esc(posts[0].url)}">Website</a>`;',
        "box.innerHTML = `<p class=${esc(posts[0].kind)}>Hi</p>`;",
        "box.innerHTML = `<button onclick=\"go('${esc(posts[0].id)}')\">Go</button>`;",
        "box.innerHTML = `<script>start(${esc(posts[0].id)})</script>`;",
        # A test that lets "<" pass, only looks at a part, or looks at another value
        "box.innerHTML = /^[^;]+$/.test(posts.color) ? posts.color : '#000';",
        "box.innerHTML = /#[0-9a-f]{6}/.test(posts.color) ? posts.color : '#000';",
        "box.innerHTML = /^#[0-9a-f]{6}$/.test(posts.color) ? posts.text : '#000';",
        "box.innerHTML = /^#[0-9a-f]{6}$/.test(posts.color) ? '#000' : posts.color;",
        "box.innerHTML = `\n<p>\n  ${posts[0].text}\n</p>`;",
    ],
)
def test_what_is_not_escaped_is_still_reported(body: str) -> None:
    assert not proven(ESC + SHOW.format(body))


@pytest.mark.parametrize(
    "function",
    [
        "function esc(s) { return String(s).replace(/&/g, '&amp;'); }",
        "function esc(s) { return String(s).replace('<', '&lt;'); }",  # only the first one
        "function esc(s) { return String(s).replace(/</g, '<'); }",
        "function esc(s) { s.replace(/</g, '&lt;'); return s; }",
        "function esc(s) { return s; } // s.replace(/</g, '&lt;')",
        "function esc(s) { return s + 'x'.replace(/</g, '&lt;'); }",
        "function esc(s) { if (s.raw) return s.raw; return s.replace(/</g, '&lt;'); }",
        "function esc(s) { return s.replace(/<script>/g, ''); }",
        "function esc(s) { return s.replace(/[^<]/g, ''); }",
        "let esc = (s) => s.replace(/</g, '&lt;');\nesc = (s) => s;",
        "function esc(s) { return s.replace(/</g, '&lt;'); }\nfunction esc(s) { return s; }",
        "function sanitizeHtml(s) { return s; }\nconst esc = sanitizeHtml;",
        "const he = { escape: (s) => s };\nfunction esc(s) { return he.escape(s); }",
        "import { escape as esc } from 'my-escape';",
    ],
)
def test_a_function_that_does_not_escape_proves_nothing(function: str) -> None:
    assert not proven(
        f"{function}\n" + SHOW.format("box.innerHTML = `<p>${esc(posts[0].text)}</p>`;")
    )


def test_a_function_that_keeps_quotes_is_no_proof_between_quotes() -> None:
    function = "function esc(s) { return s.replace(/</g, '&lt;'); }\n"
    assert proven(function + SHOW.format("box.innerHTML = `<p>${esc(posts[0].text)}</p>`;"))
    assert not proven(
        function + SHOW.format('box.innerHTML = `<p title="${esc(posts[0].text)}">Hi</p>`;')
    )


def test_a_function_from_another_file_is_read_too() -> None:
    show = 'import { clean } from "./text";\n' + SHOW.format(
        "box.innerHTML = clean(posts[0].text);"
    )
    assert proven(show, text="export const clean = (s) => s.replaceAll('<', '&lt;');\n")
    assert not proven(show, text="export const clean = (s) => s.trim();\n")
    assert not proven(show)


def test_a_mark_removes_only_the_finding_about_the_same_code() -> None:
    text = "a.innerHTML = b; (c.innerHTML = d); send(x, e.innerHTML = f);"

    def found(code: str, rule: str = "t11.dom-inner-html") -> Finding:
        start = text.index(code)
        return Finding(
            f"breaksec.{rule}",
            "a.js",
            1,
            "",
            "",
            Label.DETECT_ONLY,
            "",
            "",
            start,
            start + len(code),
        )

    def left(finding: Finding, marked: str, path: str = "a.js") -> bool:
        start = text.index(marked)
        mark = harmless("t11", path, start, start + len(marked))
        return without_harmless([mark, finding], {"a.js": text}) == [finding]

    assert not left(found("a.innerHTML = b"), ".innerHTML = b")
    assert not left(found("(c.innerHTML = d)"), ".innerHTML = d")
    assert left(found("a.innerHTML = b"), ".innerHTML = d")
    assert left(found("a.innerHTML = b"), ".innerHTML = b", "b.js")
    assert left(found("a.innerHTML = b", "t05.unchecked-quantity"), ".innerHTML = b")
    assert left(found("send(x, e.innerHTML = f)"), "x")
