import os
import secrets
import smtplib
from email.message import EmailMessage

from board.pg import query


def send_login_code(email):
    active = query("select 1 from login_codes where email = %s and expires_at > now()", (email,), one=True)
    if active:
        return
    code = f"{secrets.randbelow(100_000_000):08d}"
    query(
        "insert into login_codes (email, code, expires_at) values (%s, %s, now() + interval '15 minutes') "
        "on conflict (email) do update set code = excluded.code, tries = 0, expires_at = excluded.expires_at",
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
    allowed = query(
        "update login_codes set tries = tries + 1 where email = %s and tries < 5 and expires_at > now()",
        (email,),
    )
    if allowed != 1:
        return False
    used = query("delete from login_codes where email = %s and code = %s", (email, code))
    return used == 1
