from ..core.models import Collective
from ..core.repo import Repository, repo
from .errors import Missing, NotAMember


class MembershipService:
    def __init__(self, store: Repository):
        self.store = store

    def collective(self, cid: str) -> Collective:
        found = self.store.collectives.get(cid)
        if found is None:
            raise Missing("no such collective")
        return found

    def is_member(self, cid: str, person_id: str) -> bool:
        return person_id in self.collective(cid).members

    def require_member(self, cid: str, person_id: str) -> Collective:
        if not self.is_member(cid, person_id):
            raise NotAMember("not a grower in this collective")
        return self.collective(cid)

    def require_steward(self, cid: str, person_id: str) -> Collective:
        group = self.require_member(cid, person_id)
        if group.members[person_id] != "steward":
            raise NotAMember("stewards only")
        return group


memberships = MembershipService(repo)
