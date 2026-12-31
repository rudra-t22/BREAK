from ..core.models import SeedLot
from ..core.repo import Repository, repo
from .errors import Missing
from .membership import MembershipService, memberships


class SeedService:
    def __init__(self, store: Repository, people: MembershipService):
        self.store = store
        self.people = people

    def shelf(self, cid: str, person_id: str):
        self.people.require_member(cid, person_id)
        return self.store.lots_of(cid)

    def deposit(self, cid: str, person_id: str, data: dict) -> SeedLot:
        self.people.require_member(cid, person_id)
        lot = SeedLot(id=self.store.new_id(), collective_id=cid, **data)
        self.store.lots[lot.id] = lot
        return lot

    def discard(self, cid: str, lot_id: str, person_id: str) -> None:
        self.people.require_steward(cid, person_id)
        lot = self.store.lots.get(lot_id)
        if lot is None or lot.collective_id != cid:
            raise Missing("no such lot")
        del self.store.lots[lot_id]


seeds = SeedService(repo, memberships)
