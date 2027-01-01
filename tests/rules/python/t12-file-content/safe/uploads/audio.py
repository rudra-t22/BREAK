from fastapi import FastAPI, HTTPException, UploadFile
app = FastAPI()
SIGNATURES = (b"ID3", b"RIFF")
@app.post("/audio")
async def audio(clip: UploadFile):
    content = await clip.read()
    if len(content) > 10_000_000 or not content.startswith(SIGNATURES):
        raise HTTPException(400, "MP3 or WAV, 10 MB at most")
    with open(f"clips/{uuid4().hex}", "wb") as out:
        out.write(content)
