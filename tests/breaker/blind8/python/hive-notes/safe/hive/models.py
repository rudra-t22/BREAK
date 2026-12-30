from datetime import date

from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Keeper(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(200), unique=True, nullable=False)
    password_hash = db.Column(db.String(300), nullable=False)
    hives = db.relationship("Hive", backref="keeper")


class Hive(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    keeper_id = db.Column(db.ForeignKey("keeper.id"), nullable=False)
    name = db.Column(db.String(80), nullable=False)
    photo = db.Column(db.String(200))
    inspections = db.relationship("Inspection", backref="hive", cascade="all, delete-orphan")


class Inspection(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    hive_id = db.Column(db.ForeignKey("hive.id"), nullable=False)
    seen_on = db.Column(db.Date, default=date.today)
    notes = db.Column(db.Text, nullable=False)


class Honey(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    label = db.Column(db.String(80), nullable=False)
    story = db.Column(db.Text, default="")
    seller_id = db.Column(db.ForeignKey("keeper.id"), nullable=False)
    price_cents = db.Column(db.Integer, nullable=False)


class JarOrder(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    buyer_id = db.Column(db.ForeignKey("keeper.id"), nullable=False)
    honey_id = db.Column(db.ForeignKey("honey.id"), nullable=False)
    jars = db.Column(db.Integer, nullable=False)
    total_cents = db.Column(db.Integer, nullable=False)
