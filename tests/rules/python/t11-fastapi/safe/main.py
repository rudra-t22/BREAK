import html

from fastapi.responses import HTMLResponse


@app.get("/greet")
async def greet(name: str):
    return HTMLResponse(f"<h1>{html.escape(name)}</h1>")


@app.get("/items/{item_id}")
def item(item_id: int):
    return HTMLResponse(f"<h1>{item_id}</h1>")
