from datetime import datetime

from werkzeug.security import check_password_hash, generate_password_hash

from helpdesk.extensions import db


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(200), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), default="customer")
    active = db.Column(db.Boolean, default=True)

    def set_password(self, raw: str) -> None:
        self.password_hash = generate_password_hash(raw)

    def check_password(self, raw: str) -> bool:
        return check_password_hash(self.password_hash, raw)


class Ticket(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    requester_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    assignee_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    subject = db.Column(db.String(200), nullable=False)
    body = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), default="open")
    opened_at = db.Column(db.DateTime, default=datetime.utcnow)

    def as_dict(self) -> dict:
        return {"id": self.id, "subject": self.subject, "status": self.status}


class Comment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ticket_id = db.Column(db.Integer, db.ForeignKey("ticket.id"))
    author_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    body = db.Column(db.Text, nullable=False)
    internal = db.Column(db.Boolean, default=False)


class ApiKey(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    label = db.Column(db.String(80))
    digest = db.Column(db.String(64), unique=True)
    revoked = db.Column(db.Boolean, default=False)
