app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024


def allowed_file(name):
    return name.rsplit(".", 1)[-1].lower() in {"png", "jpg"}


@app.route("/upload", methods=["POST"])
def upload():
    f = request.files["file"]
    if not allowed_file(f.filename):
        return "no", 400
    f.save(os.path.join("uploads", secure_filename(f.filename)))
    return "ok"
