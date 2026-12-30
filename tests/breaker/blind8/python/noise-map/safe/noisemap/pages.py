from html import escape

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse

from .deps import db

router = APIRouter()

PAGE = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Noise Map</title><link rel="stylesheet" href="/static/map.css"></head>
<body>{body}</body>
</html>"""


@router.get("/r/{report_id}", response_class=HTMLResponse)
def share_page(report_id: int):
    found = db.table("reports").select("*").eq("id", report_id).eq("closed", False).execute().data
    if not found:
        raise HTTPException(404, "This report is gone")
    report = found[0]
    body = f"<h1>{escape(report['kind'].title())} noise</h1><p>{escape(report['details'])}</p>"
    body += f"<small>{report['confirmations']} neighbours agree</small>"
    return PAGE.format(body=body)
