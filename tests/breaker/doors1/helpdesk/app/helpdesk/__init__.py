from flask import Flask, jsonify

from helpdesk.blueprints import admin, agent, api, session, tickets
from helpdesk.extensions import db


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY="FAKE-not-a-secret",
        SQLALCHEMY_DATABASE_URI="sqlite:///helpdesk.db",
        ALLOW_ANONYMOUS_TICKETS=False,
        SESSION_COOKIE_SAMESITE="Lax",
        SUPPORT_FROM="support@example.com",
    )
    app.config.from_prefixed_env("HELPDESK")
    if overrides:
        app.config.update(overrides)
    db.init_app(app)

    app.register_blueprint(session.bp)
    app.register_blueprint(tickets.bp, url_prefix="/tickets")
    app.register_blueprint(agent.bp, url_prefix="/agent")
    app.register_blueprint(admin.bp, url_prefix="/admin")
    app.register_blueprint(api.bp, url_prefix="/api/v2")

    @app.get("/healthz")
    def healthz():
        return jsonify(ok=True)

    return app
