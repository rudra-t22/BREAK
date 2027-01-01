from fastapi import APIRouter, HTTPException, UploadFile
router = APIRouter()
MAX_BYTES = 8 * 1024 * 1024
@router.post("/contracts")
async def upload(file: UploadFile, me: Tenant):
    data = await file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "8 MB at most")
    if not data.startswith(b"%PDF-"):
        raise HTTPException(415, "Only PDF files")
    (STORAGE / f"{uuid4().hex}.pdf").write_bytes(data)
