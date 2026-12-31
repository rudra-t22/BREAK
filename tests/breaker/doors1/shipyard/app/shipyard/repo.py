import itertools
from dataclasses import dataclass, field


@dataclass
class Account:
    id: int
    email: str
    password_hash: str
    is_superuser: bool = False


@dataclass
class Team:
    id: int
    slug: str
    members: dict[int, str] = field(default_factory=dict)


@dataclass
class Project:
    id: int
    team_id: int
    name: str
    frozen: bool = False
    env: dict[str, str] = field(default_factory=dict)


@dataclass
class Deployment:
    id: int
    project_id: int
    ref: str
    state: str = "queued"
    log: list[str] = field(default_factory=list)


class Repo:
    def __init__(self) -> None:
        self.accounts: dict[int, Account] = {}
        self.teams: dict[int, Team] = {}
        self.projects: dict[int, Project] = {}
        self.deployments: dict[int, Deployment] = {}
        self.seq = itertools.count(1)

    def account_by_email(self, email: str) -> Account | None:
        return next((a for a in self.accounts.values() if a.email == email), None)

    def add_account(self, email: str, password_hash: str) -> Account:
        account = Account(next(self.seq), email, password_hash)
        self.accounts[account.id] = account
        return account

    def add_team(self, slug: str, owner_id: int) -> Team:
        team = Team(next(self.seq), slug, {owner_id: "admin"})
        self.teams[team.id] = team
        return team

    def add_project(self, team_id: int, name: str) -> Project:
        project = Project(next(self.seq), team_id, name)
        self.projects[project.id] = project
        return project

    def add_deployment(self, project_id: int, ref: str) -> Deployment:
        deployment = Deployment(next(self.seq), project_id, ref)
        self.deployments[deployment.id] = deployment
        return deployment

    def next_queued(self) -> Deployment | None:
        return next((d for d in self.deployments.values() if d.state == "queued"), None)


repo = Repo()
