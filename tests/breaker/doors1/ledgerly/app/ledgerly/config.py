from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="LEDGERLY_")

    database_url: str = "sqlite:///./ledgerly.db"
    auth0_domain: str = "ledgerly-dev.example.com"
    auth0_audience: str = "https://api.ledgerly.example.com"
    sync_api_key: str = "FAKE-not-a-key"
    bank_webhook_secret: str = "FAKE-not-a-secret"
    invoice_from: str = "billing@example.com"
    page_size: int = 50


@lru_cache
def get_settings() -> Settings:
    return Settings()
