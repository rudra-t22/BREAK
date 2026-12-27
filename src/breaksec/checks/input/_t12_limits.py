"""Limits that are not written next to the upload: storage buckets and upload libraries."""

from __future__ import annotations

import re

from breaksec.checks.auth._t01_code import Source, imported_file, is_code, parse
from breaksec.checks.input._t12_code import argument_texts
from breaksec.checks.input._t12_flow import SIZE, TYPE
from breaksec.models import Repo

_BUCKET_INSERT = re.compile(
    r"insert\s+into\s+(?:\"?storage\"?\.)\"?buckets\"?\s*\(([^()]{1,300})\)\s*values\s*", re.I
)
_BUCKET_UPDATE = re.compile(
    r"update\s+(?:\"?storage\"?\.)\"?buckets\"?\s+set\s+([^;]{1,600}?)(?:\bwhere\b([^;]{1,300}))?(?:;|$)",
    re.I,
)
_BUCKET_JS = re.compile(r"\.(?:createBucket|updateBucket)\s{0,9}(\()")
_COLUMNS = {"file_size_limit": SIZE, "allowed_mime_types": TYPE}


def _fields(row: str) -> list[str]:
    """'a', 5, array['x', 'y']  ->  the three values."""
    return re.findall(r"""(?:'(?:[^']|'')*'|\[[^\]]*\]|\([^()]*\)|[^,'\[(])+""", row)


def bucket_limits(repo: Repo) -> dict[str, set[str]]:
    """Bucket name -> which of the two limits the bucket has. SQL and createBucket count."""
    buckets: dict[str, set[str]] = {}
    for path in sorted(repo.files):
        text = repo.files[path]
        if path.lower().endswith(".sql"):
            _read_sql(re.sub(r"--[^\n]{0,500}", "", text), buckets)
        elif is_code(path) and "Bucket(" in text:
            source = parse(text)
            for match in _BUCKET_JS.finditer(source.bare):
                texts = argument_texts(source, match.start(1))
                if len(texts) > 1 and (name := re.match(r"[\"'`]([\w.-]{1,60})", texts[0])):
                    flags = buckets.setdefault(name[1], set())
                    for key, flag in (("fileSizeLimit", SIZE), ("allowedMimeTypes", TYPE)):
                        if key in texts[1]:
                            flags.add(flag)
    return buckets


def _read_sql(sql: str, buckets: dict[str, set[str]]) -> None:
    for match in _BUCKET_INSERT.finditer(sql):
        columns = [c.strip(' \n\t"').lower() for c in match[1].split(",")]
        rest = sql[match.end() : match.end() + 4000].split(";")[0]
        rest = re.split(r"\bon\s+conflict\b", rest, flags=re.I)[0]
        for row in re.findall(
            r"\(((?:'[^']{0,200}'|\[[^\]]{0,500}\]|\([^()]{0,100}\)|[^()'\[])+)\)", rest
        ):
            values = dict(zip(columns, (v.strip() for v in _fields(row)), strict=False))
            name = values.get("id", values.get("name", "")).strip("'")
            flags = buckets.setdefault(name, set())
            flags |= {f for c, f in _COLUMNS.items() if values.get(c, "null").lower() != "null"}
    for match in _BUCKET_UPDATE.finditer(sql):
        where = re.findall(r"'([^']{1,100})'", match[2] or "")
        for name in where or list(buckets):
            flags = buckets.setdefault(name, set())
            for column, flag in _COLUMNS.items():
                value = re.search(rf"\b{column}\s*=\s*([^\s,;]+)", match[1], re.I)
                if value:
                    flags.discard(flag) if value[1].lower() == "null" else flags.add(flag)


def resolve_text(repo: Repo, path: str, text: str, depth: int = 0) -> str:
    """An options object with the constants that it names, so `limits: LIMITS` can be read."""
    if depth > 1:
        return text
    source: Source = parse(repo.files[path])
    text = text.replace("...", " ")  # { ...LIMITS }
    for name in list(
        dict.fromkeys(re.findall(r"(?<![\w$.])[A-Za-z_$]\w{1,40}(?![\w$]|\s{0,9}:)", text))
    )[:20]:
        piece, where = source.by_name.get(name), path
        if not piece and name in source.imports:
            original, origin = source.imports[name]
            where = imported_file(repo, path, origin)
            piece = parse(repo.files[where]).by_name.get(original) if where else None
        if piece and piece.end - piece.start < 1500 and len(text) < 8000:
            code = parse(repo.files[where]).code[piece.start : piece.end]
            text += "\n" + resolve_text(repo, where, code, depth + 1)
    return text


def multer_options(text: str) -> tuple[set[str], bool]:
    """(the limits that this multer(...) has, does it write the file itself?)"""
    flags = set()
    if re.search(r"\bfileSize\b", text):
        flags.add(SIZE)
    # A fileFilter that never looks at the file accepts everything.
    if "fileFilter" in text and (
        re.search(r"\.mimetype\b|\boriginalname\b|\bmimetype\b", text)
        or not re.search(r"cb\(\s{0,9}null\s{0,9},\s{0,9}true", text)
    ):
        flags.add(TYPE)
    stores = bool(
        re.search(
            r"\bdest\b|diskStorage|multerS3|\bstorage\b(?!\s{0,9}[:(]\s{0,9}multer\.memory)", text
        )
    )
    return flags, stores and "memoryStorage" not in text


def formidable_options(text: str) -> tuple[set[str], bool]:
    flags = set()
    if re.search(r"\bmax(?:File|TotalFile)Size\b", text):
        flags.add(SIZE)
    if re.search(r"(?<![\w.])filter\b", text):
        flags.add(TYPE)
    return flags, "uploadDir" in text
