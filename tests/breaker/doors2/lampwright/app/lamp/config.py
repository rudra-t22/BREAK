import os

AUTH0_DOMAIN = os.environ.get("AUTH0_DOMAIN", "lampwright.example.com")
AUTH0_AUDIENCE = os.environ.get("AUTH0_AUDIENCE", "https://api.lampwright.example.com")
ISSUER = f"https://{AUTH0_DOMAIN}/"
JWKS_URL = f"https://{AUTH0_DOMAIN}/.well-known/jwks.json"
TENDER_HOOK_SECRET = os.environ.get("TENDER_HOOK_SECRET", "FAKE-not-a-key")
WEATHER_HOOK_SECRET = os.environ.get("WEATHER_HOOK_SECRET", "FAKE-not-a-key-either")
