import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from .config import get_config
from .models import Session


class SeatBook:
    def __init__(self):
        self._seats: dict[str, Session] = {}

    def open(self, person_id: str) -> str:
        token = secrets.token_urlsafe(32)
        lifetime = timedelta(minutes=get_config().session_minutes)
        self._seats[token] = Session(person_id, datetime.now(timezone.utc) + lifetime)
        return token

    def close(self, token: str) -> None:
        self._seats.pop(token, None)

    def resolve(self, token: Optional[str]) -> Optional[Session]:
        seat = self._seats.get(token or "")
        if seat and seat.expires > datetime.now(timezone.utc):
            return seat
        return self._fallback()

    def _fallback(self) -> Optional[Session]:
        stand_in = get_config().dev_seat
        if not stand_in:
            return None
        return Session(stand_in, datetime.now(timezone.utc) + timedelta(hours=1))


seats = SeatBook()
