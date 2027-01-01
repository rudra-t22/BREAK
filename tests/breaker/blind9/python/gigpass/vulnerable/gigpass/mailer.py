import smtplib
from email.message import EmailMessage

from gigpass.env import SMTP_HOST


def send_mail(to: str, subject: str, body: str):
    message = EmailMessage()
    message["From"] = "boxoffice@example.com"
    message["To"] = to
    message["Subject"] = subject
    message.set_content(body)
    with smtplib.SMTP(SMTP_HOST) as smtp:
        smtp.send_message(message)
