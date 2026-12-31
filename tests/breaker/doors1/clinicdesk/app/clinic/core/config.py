from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    supabase_url: str = "https://clinic-project.supabase.example.com"
    supabase_service_key: str = "FAKE-not-a-key"
    supabase_jwt_secret: str = "FAKE-not-a-secret"
    demo_mode: bool = False
    reminder_key: str = "FAKE-reminder-not-a-key"
    support_address: str = "help@example.com"

    class Config:
        env_file = ".env"


settings = Settings()
