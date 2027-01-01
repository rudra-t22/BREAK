import os

from dotenv import load_dotenv
from flask import Flask


def create_app():
    load_dotenv()
    app = Flask(__name__, instance_relative_config=True)
    app.config["SECRET_KEY"] = os.environ["FLASK_SECRET"]
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["DATABASE"] = os.path.join(app.instance_path, "kennel.db")
    app.config["UPLOAD_DIR"] = os.path.join(app.instance_path, "certificates")
    os.makedirs(app.config["UPLOAD_DIR"], exist_ok=True)

    from kennel import accounts, office, pets, stays, storage

    storage.init_app(app)
    app.register_blueprint(accounts.bp)
    app.register_blueprint(pets.bp)
    app.register_blueprint(stays.bp)
    app.register_blueprint(office.bp)
    return app
