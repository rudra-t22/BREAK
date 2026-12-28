@app.route("/upload", methods=["POST"])
def upload():
    f = request.files["file"]
    f.save(os.path.join("static/uploads", f.filename))
    return "ok"
