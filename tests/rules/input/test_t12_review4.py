"""Fourth review: ordinary code that hid an upload without limits."""

from pathlib import Path

import pytest

from breaksec.checks.input import t12_uploads
from breaksec.models import Repo

SIZE = "  if (file.size > 5_000_000) return bad();\n"
STORE = '  await supabase.storage.from("docs").upload(folder, file);\n'


def found(body, **others):
    text = (
        "export async function POST(req) {\n"
        "  const form = await req.formData();\n"
        '  const file = form.get("file");\n'
        f"{body}}}\n"
    )
    files = {"app/api/up/route.ts": text} | {k.replace("_", "."): v for k, v in others.items()}
    return [f.rule_id.split(".")[-1] for f in t12_uploads.check(Repo(Path(), files))]


@pytest.mark.parametrize(
    "choice",
    [
        '  if (file.type.startsWith("video/")) {\n    folder = "v";\n'
        '  } else {\n    folder = "f";\n  }\n',
        '  switch (file.type) {\n    case "image/png":\n      folder = "p";\n      break;\n  }\n',
    ],
)
def test_choosing_a_folder_is_not_a_type_check(choice):
    assert found(SIZE + choice + STORE) == ["upload-no-type-check"]


def test_a_switch_or_else_that_refuses_is_a_check():
    refuse = (
        '  switch (file.type) {\n    case "image/png":\n      break;\n'
        "    default:\n      return bad();\n  }\n"
    )
    assert found(SIZE + refuse + STORE) == []
    other = (
        '  if (file.type === "image/png") {\n    folder = "p";\n'
        "  } else {\n    return bad();\n  }\n"
    )
    assert found(SIZE + other + STORE) == []


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ('type !== "avatar"', ["upload-no-type-check"]),
        ('type !== "image/png"', []),
        ('type !== "png" && type !== "pdf"', []),
        ("!ALLOWED.includes(type)", []),
    ],
)
def test_the_purpose_of_an_upload_is_not_its_type(check, expected):
    text = (
        "export async function POST(req) {\n"
        "  const { image, type } = await req.json();\n"
        f"  if ({check} || image.length > 9_000_000) return bad();\n"
        '  await supabase.storage.from("docs").upload(name, Buffer.from(image, "base64"));\n'
        "}\n"
    )
    findings = t12_uploads.check(Repo(Path(), {"app/api/up/route.ts": text}))
    assert [f.rule_id.split(".")[-1] for f in findings] == expected


def test_a_check_of_the_title_is_not_a_check_of_the_image():
    text = (
        "export async function POST(req) {\n"
        "  const { image, title } = await req.json();\n"
        "  if (title.length > 100) return bad();\n"
        '  const bytes = Buffer.from(image, "base64");\n'
        '  await supabase.storage.from("docs").upload(title, bytes);\n'
        "}\n"
    )
    findings = t12_uploads.check(Repo(Path(), {"app/api/up/route.ts": text}))
    assert [f.rule_id for f in findings] == ["breaksec.t12.upload-unchecked"]


@pytest.mark.parametrize(
    ("sql", "limited"),
    [
        ("{}", True),
        ("/* {} */", False),
        ("-- {}", False),
    ],
)
def test_bucket_limits_must_be_real(sql, limited):
    row = (
        "insert into storage.buckets (id, name, file_size_limit, allowed_mime_types) "
        "values ('docs', 'docs', 5000000, '{image/png}');"
    )
    assert (found(STORE, a_sql=sql.format(row)) == []) is limited
    off = (
        "update storage.buckets set file_size_limit = null, allowed_mime_types = null "
        "where id = 'docs';"
    )
    assert found(STORE, a_sql=off) == ["upload-unchecked"]


def test_a_very_long_function_is_not_skipped_silently():
    assert found("  log(1);\n" * 2_000 + STORE) == ["upload-not-followed"]
    assert found("  cache.put(1);\n" * 300 + STORE) == ["upload-unchecked"]


def test_saving_a_form_is_not_an_upload():
    code = (
        "export async function save(formData: LinkForm) {\n"
        "  await links.update(formData.id, { title: formData.title });\n"
        "}\n"
    )
    assert t12_uploads.check(Repo(Path(), {"src/links.ts": code})) == []
