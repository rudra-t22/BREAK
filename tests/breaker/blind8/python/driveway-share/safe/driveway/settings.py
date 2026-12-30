from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env")

    database_url: str
    jwt_key: str
    stripe_key: str
    stripe_webhook_secret: str
    site_url: str = "http://localhost:8000"


settings = Settings()
