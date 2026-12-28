import random
import string
import time
from random import randint


def send_code(user):
    otp = randint(100000, 999999)
    user.reset_token = "".join(random.choices(string.ascii_letters, k=32))
    session["verification_code"] = str(random.randint(0, 9999))
    token = str(time.time())


def generate_password():
    return "".join(random.choice(string.printable) for _ in range(12))
