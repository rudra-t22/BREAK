import os
from functools import lru_cache

from pydantic import BaseModel


class Config(BaseModel):
    cookie_name: str = "sv_seat"
    session_minutes: int = 240
    dev_seat: str = ""
    purge_key: str = "FAKE-not-a-key"


@lru_cache
def get_config() -> Config:
    return Config(
        dev_seat=os.getenv("SEEDVAULT_DEV_SEAT", ""),
        purge_key=os.getenv("SEEDVAULT_PURGE_KEY", "FAKE-not-a-key"),
    )
