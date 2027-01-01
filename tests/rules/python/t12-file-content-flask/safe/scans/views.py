import os
from flask import Blueprint, abort, request
bp = Blueprint("scans", __name__)
PNG = b"\x89PNG\r\n\x1a\n"
@bp.post("/scans")
def add_scan():
    picture = request.files["scan"]
    head = picture.stream.read(8)
    picture.stream.seek(0)
    if head != PNG or request.content_length > 5_000_000:
        abort(415)
    picture.save(os.path.join("scans", uuid4().hex + ".png"))
    return "", 201
