from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .services.errors import VaultError
from .web import collective_routes, library_routes, session_routes

app = FastAPI(title="Seed Vault")


@app.exception_handler(VaultError)
async def vault_error(request: Request, exc: VaultError):
    return JSONResponse({"detail": str(exc)}, status_code=exc.status)


app.include_router(session_routes.router, prefix="/api")
app.include_router(collective_routes.router, prefix="/api")
app.include_router(library_routes.router, prefix="/api")
