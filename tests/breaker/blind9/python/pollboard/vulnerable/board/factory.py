import os

from flask import Flask

from board.sessions import login_manager
from board.views.account import account_pages
from board.views.moderation import moderation_pages
from board.views.polls import poll_pages
from board.views.threads import thread_pages


def build_app():
    app = Flask(__name__)
    app.secret_key = os.environ["BOARD_SECRET"]
    app.config.update(SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_HTTPONLY=True)
    login_manager.init_app(app)
    for blueprint in (account_pages, thread_pages, poll_pages, moderation_pages):
        app.register_blueprint(blueprint)
    return app
