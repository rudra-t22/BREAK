import os


class Settings:
    def __init__(self) -> None:
        self.token_secret = os.getenv("HIVE_TOKEN_SECRET", "FAKE-not-a-key")
        self.token_hours = int(os.getenv("HIVE_TOKEN_HOURS", "12"))
        self.preview_mode = os.getenv("HIVE_PREVIEW", "0") == "1"
        self.public_url = os.getenv("HIVE_PUBLIC_URL", "https://hives.example.com")


settings = Settings()
