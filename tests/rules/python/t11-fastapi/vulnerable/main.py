from fastapi.responses import HTMLResponse


@app.get("/greet")
async def greet(name: str):
    return HTMLResponse(f"<h1>{name}</h1>")
