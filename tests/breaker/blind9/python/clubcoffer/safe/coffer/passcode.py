import secrets
import smtplib
import time
from email.message import EmailMessage

import streamlit as st

from coffer import db

LIFETIME = 600


def send(email):
    if db.first("SELECT 1 AS live FROM passcodes WHERE email = ? AND expires > ?", (email, time.time())):
        return
    code = f"{secrets.randbelow(10**8):08d}"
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
    _, allowed = db.run(
        "UPDATE passcodes SET misses = misses + 1 WHERE email = ? AND misses < 5 AND expires > ?",
        (email, time.time()),
    )
    if allowed != 1:
        return False
    _, used = db.run("DELETE FROM passcodes WHERE email = ? AND code = ?", (email, typed))
    return used == 1
