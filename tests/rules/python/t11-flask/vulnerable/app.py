from flask import Flask, render_template_string, request
from markupsafe import Markup


@app.route("/hello")
def hello():
    name = request.args.get("name")
    return f"<h1>Hello {name}</h1>"


@app.route("/bio")
def bio():
    html = Markup(request.form["bio"])
    return render_template_string("<p>" + request.args["q"] + "</p>")


@app.route("/u/<username>")
def profile(username):
    return f"<h1>{username}</h1>"
