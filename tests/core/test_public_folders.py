"""Everyone may read a folder of Firebase Storage: a mistake, or pictures for everyone?

Only a name that is clearly public makes it a question. Any other folder stays a mistake.
"""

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


PRIVATE += ["evidence", "visa", "wills", "bank", "mri", "bikes", "kids", "pictures_of_ids"]
PRIVATE += ["private_photos", "patient_photos", "staff_media"]


@pytest.mark.parametrize(
    "folder",
    [
        "avatars/{uid}/{file}",
        "covers/{file}",
        "photos/{file=**}",
        "product_images/{file}",
        "logo/{f}",
    ],
)
def test_a_folder_that_is_clearly_for_everyone_is_a_question(folder):
    assert labels(folder, "read") == [Label.MANUAL_CHECK]


@pytest.mark.parametrize(
    ("folder", "allows"),
    [
        ("{file=**}", "read"),
        ("contracts/{file}", "read"),
        ("receipts/{uid}/{file}", "read"),
        ("users/{uid}/{file}", "read"),
        *((f"{name}/{{uid}}/{{file}}", "read") for name in PRIVATE),
        ("avatars/{file}", "read, write"),
        ("avatars/{file}", "read, delete"),
    ],
)
def test_everything_private_names_and_writing_stay_sure(folder, allows):
    assert labels(folder, allows) == [Label.DETECT_ONLY]
