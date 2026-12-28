from flask import Flask, render_template_string, request
from markupsafe import Markup, escape


@app.route("/hello")
def hello():
    name = request.args.get("name")
    return f"<h1>Hello {escape(name)}</h1>"


@app.route("/bio")
def bio():
    html = Markup("<b>fixed</b>")
    return render_template_string("<p>{{ q }}</p>", q=request.args["q"])


@app.route("/item/<int:number>")
def item(number):
    return f"<h1>{number}</h1>"
