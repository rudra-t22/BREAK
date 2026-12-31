import jwt
from jwt import PyJWKClient

from .. import config

_client = PyJWKClient(config.JWKS_URL, cache_keys=True)


def decode_access_token(token: str) -> dict:
    signing_key = _client.get_signing_key_from_jwt(token)
    return jwt.decode(
        token,
        signing_key.key,
        algorithms=["RS256"],
        audience=config.AUTH0_AUDIENCE,
        issuer=config.ISSUER,
    )
