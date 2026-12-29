from fastapi import APIRouter
from openai import OpenAI
from pydantic import BaseModel, Field
from sqlmodel import select

from ..deps import Db, Me
from ..models import User
from ..settings import settings

router = APIRouter(prefix="/match", tags=["matching"])
client = OpenAI(api_key=settings.openai_api_key)


class MatchRequest(BaseModel):
    goal: str = Field(max_length=600)


@router.post("")
def match(data: MatchRequest, user: Me, db: Db):
    tutors = db.exec(select(User).where(User.role == "tutor", User.approved)).all()
    options = "\n".join(f"- {t.full_name}: {t.subjects}" for t in tutors)
    prompt = f"You help {user.full_name} pick a tutor. Their goal: {data.goal}\nChoose only from this list:\n{options}"
    answer = client.chat.completions.create(
        model="gpt-4o-mini",
        max_tokens=250,
        messages=[{"role": "system", "content": prompt}],
    )
    return {"suggestion": answer.choices[0].message.content}
