from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from shipyard.repo import Account, repo
from shipyard.security.gate import account_of
from shipyard.security.teams import project_for

router = APIRouter(prefix="/projects/{project_id}")
Me = Annotated[Account, Depends(account_of)]


class DeployIn(BaseModel):
    ref: str = "main"


class EnvIn(BaseModel):
    values: dict[str, str]


@router.post("/deployments", status_code=202)
def deploy(project_id: int, body: DeployIn, account: Me):
    project = project_for(project_id, account, "developer")
    if project.frozen:
        raise HTTPException(409, "Deployments are frozen")
    return repo.add_deployment(project.id, body.ref)


@router.get("/env")
def read_env(project_id: int, account: Me):
    project = repo.projects.get(project_id)
    if project is None:
        raise HTTPException(404, "Project not found")
    return project.env


@router.put("/env")
def write_env(project_id: int, body: EnvIn, account: Me):
    project = project_for(project_id, account, minimum="admin")
    project.env.update(body.values)
    return {"keys": sorted(project.env)}


@router.post("/freeze")
def freeze(project_id: int, account: Me, frozen: bool = True):
    project = project_for(project_id, account, "admin")
    project.frozen = frozen
    return {"frozen": project.frozen}
