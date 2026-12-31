import os

SECRET_KEY = os.environ.get("SHIPYARD_SECRET", "FAKE-not-a-secret")
TOKEN_MINUTES = int(os.environ.get("SHIPYARD_TOKEN_MINUTES", "60"))
RUNNER_KEYS = {
    k for k in os.environ.get("SHIPYARD_RUNNER_KEYS", "FAKE-runner-not-a-key").split(",") if k
}
SIGNUP_OPEN = os.environ.get("SHIPYARD_SIGNUP", "1") == "1"
