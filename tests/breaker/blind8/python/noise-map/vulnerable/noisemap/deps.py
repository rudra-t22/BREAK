import os

from dotenv import load_dotenv
from fastapi import Depends, Header, HTTPException
from supabase import AuthError, Client, create_client

load_dotenv()

# Runs on the server only, so it may use the service key
db: Client = create_client(os.environ["SUPABASE_URL"], os.environ["SUPABASE_SERVICE_KEY"])


def resident(authorization: str = Header()) -> dict:
    try:
        user = db.auth.get_user(authorization.removeprefix("Bearer ")).user
    except AuthError:
        raise HTTPException(401, "Sign in first")
    rows = db.table("residents").select("*").eq("id", user.id).execute().data
    if not rows:
        raise HTTPException(403, "Pick a nickname first")
    return rows[0]


def warden(me: dict = Depends(resident)) -> dict:
    if not me["is_warden"]:
        raise HTTPException(403, "Wardens only")
    return me
