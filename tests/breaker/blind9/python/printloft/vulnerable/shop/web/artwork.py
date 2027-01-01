
from flask import Blueprint, redirect, render_template, request, url_for
from werkzeug.utils import secure_filename

from shop.clients import store
from shop.helpers import current_uid, requires_customer

blueprint = Blueprint("artwork", __name__, url_prefix="/artwork")


@blueprint.route("", methods=["GET"])
@requires_customer
def form():
    return render_template("artwork.html")


@blueprint.route("", methods=["POST"])
@requires_customer
def submit():
    upload = request.files["image"]
    name = secure_filename(upload.filename)
    path = f"{current_uid()}/{name}"
    store.storage.from_("artwork").upload(path, upload.read(), {"content-type": upload.mimetype})
    store.table("artworks").insert({"customer_id": current_uid(), "path": path}).execute()
    return redirect(url_for("catalog.shelf"))
