"""Everyone may read a folder of Firebase Storage: a mistake, or pictures for everyone?"""

from pathlib import Path

import pytest

from breaksec.checks.secrets import t14_firebase
from breaksec.models import Label, Repo

PRIVATE = ["kyc", "resumes", "cv", "scans", "xrays", "ids", "taxes", "attachments", "files"]
RULES = """rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /%s {
      allow %s;
    }
  }
}
"""


def labels(folder, allows):
    files = {"storage.rules": RULES % (folder, allows), "firebase.json": "{}"}
    found = t14_firebase.check(Repo(Path(), files))
    return [f.label for f in found if f.rule_id == "breaksec.t14.firebase-open-to-everyone"]


@pytest.mark.parametrize(
    "folder", ["bikes/{uid}/{file}", "covers/{file}", "radios/{file=**}", "kids/{file}"]
)
def test_a_folder_that_can_be_for_everyone_is_a_question(folder):
    assert labels(folder, "read") == [Label.MANUAL_CHECK]


@pytest.mark.parametrize(
    ("folder", "allows"),
    [
        ("{file=**}", "read"),
        ("contracts/{file}", "read"),
        ("receipts/{uid}/{file}", "read"),
        ("users/{uid}/{file}", "read"),
        *((f"{name}/{{uid}}/{{file}}", "read") for name in PRIVATE),
        ("bikes/{file}", "read, write"),
        ("bikes/{file}", "read, delete"),
    ],
)
def test_everything_private_names_and_writing_stay_sure(folder, allows):
    assert labels(folder, allows) == [Label.DETECT_ONLY]
