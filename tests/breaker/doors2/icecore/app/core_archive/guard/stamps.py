from fastapi import Depends, HTTPException

from .identity import Researcher, field_user


def require_stamp(stamp: str = "curator", alternative: str = ""):
    accepted = {stamp, alternative} - {""}

    async def checker(user: Researcher = Depends(field_user)) -> Researcher:
        if not accepted & user.stamps:
            raise HTTPException(403, "your passport lacks the stamp for this")
        return user

    return checker


curator_stamp = require_stamp("curator")
