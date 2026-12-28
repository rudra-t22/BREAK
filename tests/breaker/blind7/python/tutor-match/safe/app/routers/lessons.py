from fastapi import APIRouter, HTTPException
from sqlmodel import or_, select

from ..deps import Db, Me
from ..models import Lesson, LessonIn, NotesIn, User

router = APIRouter(prefix="/lessons", tags=["lessons"])


@router.get("")
def my_lessons(user: Me, db: Db):
    return db.exec(select(Lesson).where(or_(Lesson.student_id == user.id, Lesson.tutor_id == user.id))).all()


@router.post("", status_code=201)
def book(data: LessonIn, user: Me, db: Db):
    tutor = db.get(User, data.tutor_id)
    if tutor is None or tutor.role != "tutor" or not tutor.approved:
        raise HTTPException(404, "Tutor not found")
    lesson = Lesson(student_id=user.id, **data.model_dump())
    db.add(lesson)
    db.commit()
    db.refresh(lesson)
    return lesson


@router.put("/{lesson_id}/notes")
def change_notes(lesson_id: int, data: NotesIn, user: Me, db: Db):
    lesson = db.get(Lesson, lesson_id)
    if lesson is None or user.id not in (lesson.student_id, lesson.tutor_id):
        raise HTTPException(404, "Lesson not found")
    lesson.private_notes = data.private_notes
    db.add(lesson)
    db.commit()
    db.refresh(lesson)
    return lesson
