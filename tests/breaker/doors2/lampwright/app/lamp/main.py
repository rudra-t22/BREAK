from fastapi import FastAPI

from .api import duties, feeds, stations

app = FastAPI(title="Lampwright", docs_url="/docs")
app.include_router(stations.router, prefix="/v1")
app.include_router(duties.router, prefix="/v1")
app.include_router(feeds.router)


@app.get("/healthz")
async def healthz():
    return {"status": "burning"}
