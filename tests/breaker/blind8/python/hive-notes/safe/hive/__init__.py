import os

from dotenv import load_dotenv
from flask import Flask
from flask_login import LoginManager

from .models import Keeper, db

login_manager = LoginManager()
login_manager.login_view = "auth.login"


@login_manager.user_loader
def load_keeper(keeper_id):
    return db.session.get(Keeper, int(keeper_id))


def create_app():
    load_dotenv()
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ["FLASK_SECRET_KEY"]
    app.config["SQLALCHEMY_DATABASE_URI"] = os.environ["DATABASE_URL"]
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["PHOTO_DIR"] = os.path.join(app.static_folder, "photos")
    app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
    os.makedirs(app.config["PHOTO_DIR"], exist_ok=True)

    db.init_app(app)
    login_manager.init_app(app)

    from .auth import bp as auth_bp
    from .hives import bp as hives_bp
    from .honey import bp as honey_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(hives_bp)
    app.register_blueprint(honey_bp, url_prefix="/honey")

    with app.app_context():
        db.create_all()
    return app
