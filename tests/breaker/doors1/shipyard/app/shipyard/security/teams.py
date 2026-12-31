import functools

from fastapi import HTTPException

from shipyard.repo import Account, Project, repo

LEVELS = {"viewer": 0, "developer": 1, "admin": 2}


def membership_level(team_id: int, account: Account) -> int:
    team = repo.teams.get(team_id)
    if team is None or account.id not in team.members:
        raise HTTPException(404, "Team not found")
    return LEVELS[team.members[account.id]]


def project_for(project_id: int, account: Account, minimum: str = "viewer") -> Project:
    project = repo.projects.get(project_id)
    if project is None:
        raise HTTPException(404, "Project not found")
    if membership_level(project.team_id, account) < LEVELS[minimum]:
        raise HTTPException(403, "Not enough rights")
    return project


def team_role(minimum: str):
    def decorate(handler):
        @functools.wraps(handler)
        def wrapper(*args, **kwargs):
            if membership_level(kwargs["team_id"], kwargs["account"]) < LEVELS[minimum]:
                raise HTTPException(403, "Not enough rights")
            return handler(*args, **kwargs)

        return wrapper

    return decorate


def superuser(account: Account) -> None:
    if not account.is_superuser:
        raise HTTPException(403, "Operators only")
