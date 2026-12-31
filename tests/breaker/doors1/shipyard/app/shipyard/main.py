from fastapi import Depends, FastAPI

from shipyard.routers import auth, machines, projects, teams
from shipyard.security.gate import authenticate

app = FastAPI(title="Shipyard", dependencies=[Depends(authenticate)])

app.include_router(auth.router)
app.include_router(teams.router)
app.include_router(projects.router)
app.include_router(machines.router)
