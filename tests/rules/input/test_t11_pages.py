"""Pages of Vue, Svelte, Astro and Python templates."""

import time
from pathlib import Path

import pytest

from breaksec.checks.input import t11_pages
from breaksec.models import Repo
from breaksec.safety import script_of
from breaksec.semgrep_runner import run_semgrep


def found(path, line):
    return [f.line for f in t11_pages.check(Repo(Path(), {path: f"<b>hi</b>\n{line}\n"}))]


@pytest.mark.parametrize(
    ("path", "line"),
    [
        ("src/User.vue", '<p v-html="user.bio" />'),
        ("src/User.svelte", "{@html user.bio}"),
        ("src/user.astro", "<p set:html={user.bio} />"),
        ("templates/user.html", "<p>{{ user.bio | safe }}</p>"),
    ],
)
def test_html_from_a_value(path, line):
    assert found(path, line) == [2]


@pytest.mark.parametrize(
    ("path", "line"),
    [
        ("src/User.vue", "<p>{{ user.bio }}</p>"),
        ("src/User.vue", '<p v-html="DOMPurify.sanitize(user.bio)" />'),
        ("src/User.svelte", "{@html ICONS}"),
        ("templates/user.html", "<p>{{ user.bio }}</p> {{ form.as_p | safe }}"),
        ("src/User.test.vue", '<p v-html="user.bio" />'),
    ],
)
def test_safe_pages(path, line):
    assert found(path, line) == []


def test_only_the_script_is_read_and_lines_stay_the_same():
    page = (
        "<template>\n  <p>don't</p>\n</template>\n"
        '<script setup lang="ts">\nconst é = 1;\n</script>\n'
    )
    code = script_of("a.vue", page)
    assert len(code) == len(page) and code.count("\n") == page.count("\n")
    assert code.split("\n")[4] == "const é = 1;" and "don't" not in code
    assert "secret()" in script_of("a.astro", "---\nsecret()\n---\n<p>x</p>\n")


def test_rules_look_inside_the_script():
    page = "<p>it's</p>\n<script>\nconst loginCode = Math.random();\n</script>\n"
    result = run_semgrep(Repo(Path(), {"src/Login.vue": page, "src/Empty.vue": "<p>it's</p>"}))
    assert [(f.path, f.line) for f in result.findings] == [("src/Login.vue", 3)]
    assert result.warnings == []


@pytest.mark.parametrize("unit", ["<script>", "{{ a | safe ", 'v-html="', "{@html ", "---\n"])
def test_hostile_pages_are_quick(unit):
    text = unit * (190_000 // len(unit))
    start = time.process_time()
    for ending in ("vue", "svelte", "astro", "html"):
        script_of(f"a.{ending}", text)
        t11_pages.check(Repo(Path(), {f"a.{ending}": text}))
    assert time.process_time() - start < 10
