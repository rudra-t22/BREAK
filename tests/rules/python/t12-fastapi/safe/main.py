@app.post("/upload")
async def upload(file: UploadFile):
    content = await file.read(MAX_SIZE + 1)
    if len(content) > MAX_SIZE or file.content_type not in ("image/png",):
        raise HTTPException(400)
    with open(f"uploads/{uuid4()}.png", "wb") as out:
        out.write(content)
