from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from shipyard.repo import repo

router = APIRouter()


class Report(BaseModel):
    state: str
    lines: list[str] = []


class PushEvent(BaseModel):
    project_id: int
    ref: str


@router.post("/runner/claim")
def claim():
    job = repo.next_queued()
    if job is None:
        return {"job": None}
    job.state = "running"
    project = repo.projects[job.project_id]
    return {"job": job, "env": project.env}


@router.post("/runner/deployments/{deployment_id}")
def report(deployment_id: int, body: Report):
    job = repo.deployments.get(deployment_id)
    if job is None:
        raise HTTPException(404, "Unknown deployment")
    job.state = body.state
    job.log.extend(body.lines)
    return job


@router.post("/hooks/push", status_code=202)
def on_push(event: PushEvent):
    project = repo.projects.get(event.project_id)
    if project is None or project.frozen:
        raise HTTPException(404, "Nothing to deploy")
    return repo.add_deployment(project.id, event.ref)


@router.get("/badges/{project_id}")
def badge(project_id: int):
    states = [d.state for d in repo.deployments.values() if d.project_id == project_id]
    return {"state": states[-1] if states else "none"}


@router.get("/status")
def status():
    return {"queued": sum(1 for d in repo.deployments.values() if d.state == "queued")}
