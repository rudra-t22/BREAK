from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from shipyard.repo import Account, repo
from shipyard.security.gate import account_of
from shipyard.security.teams import membership_level, superuser, team_role

router = APIRouter()
Me = Annotated[Account, Depends(account_of)]


class TeamIn(BaseModel):
    slug: str


class MemberIn(BaseModel):
    account_id: int
    role: str = "developer"


class ProjectIn(BaseModel):
    name: str


@router.post("/teams", status_code=201)
def create_team(body: TeamIn, account: Me):
    if any(t.slug == body.slug for t in repo.teams.values()):
        raise HTTPException(409, "Slug taken")
    return repo.add_team(body.slug, account.id)


@router.post("/teams/{team_id}/members")
@team_role("admin")
def add_member(team_id: int, body: MemberIn, account: Me):
    team = repo.teams[team_id]
    team.members[body.account_id] = body.role
    return team


@router.get("/teams/{team_id}/projects")
def team_projects(team_id: int, account: Me):
    membership_level(team_id, account)
    return [p for p in repo.projects.values() if p.team_id == team_id]


@router.post("/teams/{team_id}/projects", status_code=201)
def create_project(team_id: int, body: ProjectIn, account: Me):
    if team_id not in repo.teams:
        raise HTTPException(404, "Team not found")
    return repo.add_project(team_id, body.name)


@router.get("/operator/accounts")
def every_account(account: Me):
    superuser(account)
    return [{"id": a.id, "email": a.email} for a in repo.accounts.values()]
