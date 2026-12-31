from dataclasses import dataclass

import jwt
from jwt import PyJWKClient

from ledgerly.config import Settings


@dataclass(frozen=True)
class Principal:
    sub: str
    email: str
    permissions: frozenset[str]


class TokenError(Exception):
    pass


class Auth0Verifier:
    def __init__(self, settings: Settings) -> None:
        self.issuer = f"https://{settings.auth0_domain}/"
        self.audience = settings.auth0_audience
        self.jwks = PyJWKClient(f"{self.issuer}.well-known/jwks.json")

    def verify(self, token: str) -> Principal:
        try:
            key = self.jwks.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                key.key,
                algorithms=["RS256"],
                audience=self.audience,
                issuer=self.issuer,
            )
        except jwt.PyJWTError as exc:
            raise TokenError(str(exc)) from exc
        return Principal(
            sub=claims["sub"],
            email=claims.get("email", ""),
            permissions=frozenset(claims.get("permissions", [])),
        )
