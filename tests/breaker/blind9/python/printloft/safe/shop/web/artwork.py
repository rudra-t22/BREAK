import uuid

from flask import Blueprint, redirect, render_template, request, url_for
from werkzeug.utils import secure_filename

from shop.clients import store
from shop.helpers import current_uid, requires_customer

blueprint = Blueprint("artwork", __name__, url_prefix="/artwork")
IMAGE_TYPES = {"jpg": ("image/jpeg", b"\xff\xd8\xff"), "png": ("image/png", b"\x89PNG")}
MAX_ARTWORK_BYTES = 8 * 1024 * 1024


@blueprint.route("", methods=["GET"])
@requires_customer
def form():
    return render_template("artwork.html")


@blueprint.route("", methods=["POST"])
@requires_customer
def submit():
    upload = request.files["image"]
    name = secure_filename(upload.filename)
    extension = name.rsplit(".", 1)[-1].lower()
    data = upload.read(MAX_ARTWORK_BYTES + 1)
    kind = IMAGE_TYPES.get(extension)
    if kind is None or len(data) > MAX_ARTWORK_BYTES or not data.startswith(kind[1]):
        return render_template("artwork.html", error="Send a JPG or PNG under 8 MB."), 400
    path = f"{current_uid()}/{uuid.uuid4().hex}.{extension}"
    store.storage.from_("artwork").upload(path, data, {"content-type": kind[0]})
    store.table("artworks").insert({"customer_id": current_uid(), "path": path}).execute()
    return redirect(url_for("catalog.shelf"))
