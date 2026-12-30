from fastapi import APIRouter, Depends

from .deps import db, resident, warden

router = APIRouter(prefix="/api/wardens", tags=["wardens"])


@router.get("/contacts/{resident_id}", dependencies=[Depends(warden)])
def contact(resident_id: str):
    return db.table("contact_details").select("*").eq("resident_id", resident_id).execute().data


@router.post("/reports/{report_id}/close", dependencies=[Depends(resident)])
def close(report_id: int):
    db.table("reports").update({"closed": True}).eq("id", report_id).execute()
    return {"closed": report_id}
