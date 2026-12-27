"""Each upload gets the rule that names what is missing, as the comments in the case say."""

import re
from pathlib import Path

from breaksec.safety import load_repo
from breaksec.semgrep_runner import run_semgrep

CASE = Path(__file__).parent / "t12-uploads" / "vulnerable"
RULES = {
    "unchecked": "upload-unchecked",
    "no type check": "upload-no-type-check",
    "no size limit": "upload-no-size-limit",
    "allows SVG": "upload-allows-svg",
    "user's": "upload-user-file-name",
    "checked elsewhere": "upload-checked-elsewhere",
    "checked only in the browser": "upload-from-browser",
}


def test_each_upload_names_what_is_missing():
    repo = load_repo(CASE)
    expected = {}
    for path, text in repo.files.items():
        for number, line in enumerate(text.splitlines(), 1):
            if comment := re.search(f"// ({'|'.join(RULES)})", line):
                expected[path, number] = "breaksec.t12." + RULES[comment[1]]
    found = {(f.path, f.line): f.rule_id for f in run_semgrep(repo).findings}
    assert found == expected
