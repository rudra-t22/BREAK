from flask import Flask

from shop.settings import SESSION_SECRET
from shop.web import account, artwork, catalog, checkout

app = Flask(__name__, template_folder="shop/templates")
app.secret_key = SESSION_SECRET
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

for module in (account, catalog, artwork, checkout):
    app.register_blueprint(module.blueprint)
