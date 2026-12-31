class VaultError(Exception):
    status = 400


class NotAMember(VaultError):
    status = 403


class Missing(VaultError):
    status = 404


class NotEnoughSeed(VaultError):
    status = 409
