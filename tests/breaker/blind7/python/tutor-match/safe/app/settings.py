from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env")

    database_url: str
    jwt_secret: str
    openai_api_key: str
    mail_api_url: str
    mail_api_key: str
    site_url: str = "http://localhost:5173"


settings = Settings()
