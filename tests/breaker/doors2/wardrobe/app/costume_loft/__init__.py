import os

from flask import Flask, jsonify

from .errors import LoftError
from .views import admin, costumes, fittings, hooks, productions


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.update(
        SUPABASE_JWT_SECRET=os.getenv("SUPABASE_JWT_SECRET", "FAKE-not-a-key"),
        TICKETING_SECRET=os.getenv("TICKETING_SECRET", "FAKE-not-a-key"),
        MAX_CONTENT_LENGTH=256 * 1024,
    )
    app.register_blueprint(costumes.bp, url_prefix="/api/costumes")
    app.register_blueprint(fittings.bp, url_prefix="/api/fittings")
    app.register_blueprint(productions.bp, url_prefix="/api/productions")
    app.register_blueprint(admin.bp, url_prefix="/api/admin")
    app.register_blueprint(hooks.bp, url_prefix="/api/hooks")

    @app.errorhandler(LoftError)
    def loft_error(err):
        return jsonify(error=err.message), err.status

    @app.get("/api/me")
    def whoami():
        from .auth import read_performer

        person = read_performer()
        return jsonify(id=person["id"], email=person["email"], crew=person["crew"])

    return app
