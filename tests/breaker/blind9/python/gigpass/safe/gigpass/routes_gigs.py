from fastapi import APIRouter, HTTPException

from gigpass.mongo import mongo, oid

gigs_router = APIRouter(prefix="/gigs")


def present(gig: dict) -> dict:
    return {
        "id": str(gig["_id"]),
        "artist": gig["artist"],
        "venue": gig["venue"],
        "price_cents": gig["price_cents"],
        "seats_left": gig["seats_left"],
    }


@gigs_router.get("")
def upcoming():
    return [present(g) for g in mongo.gigs.find().sort("date", 1).limit(100)]


@gigs_router.get("/{gig_id}")
def detail(gig_id: str):
    gig = mongo.gigs.find_one({"_id": oid(gig_id)})
    if not gig:
        raise HTTPException(404, "No such gig")
    return present(gig)
