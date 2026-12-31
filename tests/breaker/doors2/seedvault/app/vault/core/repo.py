import uuid

from .models import Collective, Loan, Person, SeedLot


class Repository:
    def __init__(self):
        self.people: dict[str, Person] = {}
        self.collectives: dict[str, Collective] = {}
        self.lots: dict[str, SeedLot] = {}
        self.loans: dict[str, Loan] = {}
        self.invites: list[dict] = []

    @staticmethod
    def new_id() -> str:
        return uuid.uuid4().hex[:12]

    def person_by_handle(self, handle: str):
        return next((p for p in self.people.values() if p.handle == handle), None)

    def collectives_of(self, person_id: str):
        return [c for c in self.collectives.values() if person_id in c.members]

    def lots_of(self, collective_id: str):
        return [s for s in self.lots.values() if s.collective_id == collective_id]

    def loans_of(self, person_id: str):
        return [loan for loan in self.loans.values() if loan.person_id == person_id]

    def drop_old_invites(self) -> int:
        before = len(self.invites)
        self.invites = [i for i in self.invites if not i.get("expired")]
        return before - len(self.invites)


repo = Repository()
