import os
import random
import smtplib
from email.message import EmailMessage

from board.pg import query


def send_login_code(email):
    code = f"{random.randint(0, 9999):04d}"
    query(
        "insert into login_codes (email, code, expires_at) values (%s, %s, now() + interval '15 minutes') "
        "on conflict (email) do update set code = excluded.code, expires_at = excluded.expires_at",
        (email, code),
    )
    message = EmailMessage()
    message["From"] = "board@example.org"
    message["To"] = email
    message["Subject"] = "Your sign-in code"
    message.set_content(f"Your code is {code}. It works for 15 minutes.")
    with smtplib.SMTP(os.environ.get("SMTP_HOST", "localhost")) as smtp:
        smtp.send_message(message)


def redeem_code(email, code):
    used = query(
        "delete from login_codes where email = %s and code = %s and expires_at > now()", (email, code)
    )
    return used == 1
