from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

db = SQLAlchemy()


class Customer(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(200), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    store_credit = db.Column(db.Integer, nullable=False, default=0)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Coffee(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    origin = db.Column(db.String(120), nullable=False)
    price_cents = db.Column(db.Integer, nullable=False)


class CartLine(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    customer_id = db.Column(db.ForeignKey("customer.id"), nullable=False)
    coffee_id = db.Column(db.ForeignKey("coffee.id"), nullable=False)
    unit_cents = db.Column(db.Integer, nullable=False)
    bags = db.Column(db.Integer, nullable=False, default=1)
    coffee = db.relationship(Coffee)
    __table_args__ = (db.CheckConstraint("bags BETWEEN 1 AND 20", name="bags_in_range"),)


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    customer_id = db.Column(db.ForeignKey("customer.id"), nullable=False)
    total_cents = db.Column(db.Integer, nullable=False)
    status = db.Column(db.String(20), nullable=False, default="waiting")
    stripe_session = db.Column(db.String(200))


class GiftCard(db.Model):
    code = db.Column(db.String(40), primary_key=True)
    value_cents = db.Column(db.Integer, nullable=False)
    redeemed = db.Column(db.Boolean, nullable=False, default=False)
