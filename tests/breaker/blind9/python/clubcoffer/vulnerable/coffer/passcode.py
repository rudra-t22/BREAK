import random
import smtplib
import time
from email.message import EmailMessage

import streamlit as st

from coffer import db

LIFETIME = 600


def send(email):
    code = str(random.randint(1000, 9999))
    db.run(
        "INSERT OR REPLACE INTO passcodes (email, code, expires) VALUES (?, ?, ?)",
        (email, code, time.time() + LIFETIME),
    )
    mail = EmailMessage()
    mail["From"] = "coffer@example.org"
    mail["To"] = email
    mail["Subject"] = "Club Coffer sign-in"
    mail.set_content(f"Your sign-in code: {code}")
    with smtplib.SMTP(st.secrets.get("SMTP_HOST", "localhost")) as server:
        server.send_message(mail)


def check(email, typed):
    _, used = db.run(
        "DELETE FROM passcodes WHERE email = ? AND code = ? AND expires > ?", (email, typed, time.time())
    )
    return used == 1
