import os

MONGO_URL = os.environ.get("MONGO_URL", "mongodb://localhost:27017")
TOKEN_KEY = os.environ["TOKEN_KEY"]
STRIPE_KEY = os.environ["STRIPE_SECRET_KEY"]
STRIPE_WEBHOOK_SECRET = os.environ["STRIPE_WEBHOOK_SECRET"]
PUBLIC_URL = os.environ.get("PUBLIC_URL", "https://gigpass.example.com")
SMTP_HOST = os.environ.get("SMTP_HOST", "localhost")
