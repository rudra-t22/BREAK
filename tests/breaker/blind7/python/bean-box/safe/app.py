import stripe
from flask import Flask
from flask_login import LoginManager

from config import Config
from models import Customer, db


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    stripe.api_key = app.config["STRIPE_SECRET_KEY"]

    db.init_app(app)
    manager = LoginManager(app)
    manager.login_view = "account.login"

    @manager.user_loader
    def load_customer(customer_id):
        return db.session.get(Customer, int(customer_id))

    from account import account
    from checkout import checkout
    from shop import shop

    app.register_blueprint(account)
    app.register_blueprint(shop)
    app.register_blueprint(checkout)

    with app.app_context():
        db.create_all()
    return app


if __name__ == "__main__":
    create_app().run()
