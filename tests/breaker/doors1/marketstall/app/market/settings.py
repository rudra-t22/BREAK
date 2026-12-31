from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MARKET_")

    firebase_project: str = "marketstall-demo"
    allow_guest_checkout: bool = False
    stripe_secret: str = "FAKE-not-a-key"
    stripe_webhook_secret: str = "FAKE-not-a-secret"
    ops_token: str = "FAKE-ops-not-a-key"


settings = Settings()
