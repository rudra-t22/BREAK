from collections import Counter

from fastapi import FastAPI

from .records import archive
from .routes import cores, freezers, loans

app = FastAPI(title="Ice Core Archive")

for module in (cores, loans, freezers):
    app.include_router(module.router, prefix="/api")


@app.get("/api/stats")
async def stats():
    per_glacier = Counter(core.glacier for core in archive.cores.values())
    return {
        "cores": len(archive.cores),
        "metres": sum(core.depth_m for core in archive.cores.values()),
        "glaciers": dict(per_glacier),
    }
