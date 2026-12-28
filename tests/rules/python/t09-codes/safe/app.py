import random
import secrets
import time


def send_code(user):
    otp = secrets.randbelow(900000) + 100000
    token = secrets.token_urlsafe(32)
    password = "".join(random.SystemRandom().choice(letters) for _ in range(12))
    color = random.choice(["red", "blue"])
    token_expires = time.time() + 600
    secret_number = random.randint(1, 100)
    status_code = random.choice([200, 500])
