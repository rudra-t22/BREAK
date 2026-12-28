"""Each upload gets the rule that names what is missing, as the comments in the case say."""

import re
import time
from pathlib import Path

import pytest

from breaksec.checks.input.t12_uploads import check
from breaksec.models import Repo
from breaksec.safety import load_repo

CASE = Path(__file__).parent / "t12-uploads" / "vulnerable"
RULES = {
    "unchecked": "upload-unchecked",
    "no type check": "upload-no-type-check",
    "no size limit": "upload-no-size-limit",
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
    found = {(f.path, f.line): f.rule_id for f in check(repo)}
    assert found == expected


HOSTILE = [
    *("/*", "'", "`", "\\", "a", "(", "{", "[", "if (", "if (a) {", "return ", "await ", ".x\n"),
    *("const a = ", "const {", "const a = b\n", "x = ", "for (const a of ", "a.map((b) => "),
    *("a.upload(b, file);\n", "put(a, file);\n", "writeFile(a, file);\n", "a.pipe(b);\n"),
    *("check(file);\n", "if (file.size > 1) return;\n", "file: File, ", "form.get(", "z.a("),
    *(
        ".filter((a) => ",
        "multer(",
        "formidable(",
        "new Upload({",
        ".from('",
        "createPresignedPost(",
        "z.object({}).parse(",
    ),
    *(
        "function f(file: File) { put(a, file); f(file) }\n",
        "insert into storage.buckets (a) values ('",
    ),
    *("req.file.x;\n", "`${file}` ", "a.filter((f) => ", "checkIt(checkIt("),
    *("update storage.buckets set ", "          ", "a.parse(", "(await a.formData()).get(", "!"),
]


@pytest.mark.parametrize("unit", HOSTILE)
def test_hostile_files_are_fast(unit):
    text = (
        "'use client';\nimport multer from 'multer';\nexport async function POST(request) {\n"
        "const file = (await request.formData()).get('f') as File;\nput('a', file);\n"
    )
    text += unit * (200_000 // len(unit))
    repo = Repo(Path(), {"app/api/route.ts": text, "a.sql": text})
    start = time.process_time()
    check(repo)
    assert time.process_time() - start < 3
