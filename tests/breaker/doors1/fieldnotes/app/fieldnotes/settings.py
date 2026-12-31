from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env")

    clerk_issuer: str = "https://clerk.fieldnotes.example.com"
    clerk_jwks_url: str = "https://clerk.fieldnotes.example.com/.well-known/jwks.json"
    admin_user_ids: list[str] = []
    dev_auth_bypass: bool = False
    dev_user_id: str = "user_dev_FAKE"
    export_dir: str = "/tmp/fieldnotes"


settings = Settings()
