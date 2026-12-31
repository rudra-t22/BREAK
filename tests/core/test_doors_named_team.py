"""The caller says which crew it is about. To be in that crew only helps if the thing belongs to it.

`DELETE /boats/5?crew_id=1`: somebody of crew 1 may not delete a boat of crew 2. So the check only
counts as "certain people" if the boat is looked up with that same crew, or the crew with the boat.
"""

import time
from pathlib import Path

import pytest

from breaksec.doors import Door, Opens, python
from breaksec.models import Repo

A, C, U = Opens.ACCOUNT, Opens.CERTAIN, Opens.UNSURE

START = """
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request
from flask_login import current_user
from models import Boat, Crew, Membership, Task
app = FastAPI()
def get_current_user(request: Request):
    person = db.query(User).filter(User.id == request.session["user_id"]).first()
    if person is None:
        raise HTTPException(401)
    return person
"""
REFUSE = "    if not m:\n        raise HTTPException(403)\n"


def lines(text: str) -> str:
    """ "|" is a new line, and "OR" is a "|" in the code."""
    return "".join(f"    {line}\n" for line in text.split("|")).replace(" OR ", " | ")


def door(body: str, url: str = "/boats/{boat_id}", more: str = "", verb: str = "delete") -> Door:
    """`more`: other parameters, such as crew_id"""
    code = (
        f"@app.{verb}('{url}')\n"
        f"def page({more} me=Depends(get_current_user), db=Depends(get_db)):\n{lines(body)}"
    )
    (found,) = python.check(Repo(Path(), {"main.py": START + code}))
    return found


CREW = "crew_id: int, boat_id: int,"
CHECK = {
    "orm": "m = db.query(Membership).filter(Membership.crew_id == crew_id, "
    "Membership.user_id == me.id).first()|if not m: raise HTTPException(403)",
    "select": "m = db.scalar(select(Membership).where(Membership.crew_id == crew_id)"
    ".where(Membership.user_id == me.id))|if m is None: raise HTTPException(403)",
    "sql": "m = db.execute('SELECT 1 FROM memberships WHERE crew_id = ? AND user_id = ?', "
    "(crew_id, me.id)).fetchone()|if not m: raise HTTPException(403)",
    "a role": "m = db.query(Membership).filter_by(crew_id=crew_id, user_id=me.id).first()"
    "|if not m or m.role != 'captain': raise HTTPException(403)",
    "a list": "crew = db.get(Crew, crew_id)|if me.id not in crew.members: raise HTTPException(403)",
    "roles in the crew": "crew = db.crews.find_one({'_id': crew_id})"
    "|if crew['roles'].get(me.id) != 'captain': raise HTTPException(403)",
}
LOOSE = {
    "by its own number": "db.query(Boat).filter(Boat.id == boat_id).delete()",
    "looked up first": "boat = db.get(Boat, boat_id)|db.delete(boat)",
    "sql": "db.execute('DELETE FROM boats WHERE id = ?', (boat_id,))",
    "all of them": "db.query(Boat).delete()",
    "of that crew, or not": "db.query(Boat).filter((Boat.id == boat_id) "
    "OR (Boat.crew_id == crew_id)).delete()",
    "not of that crew": "db.query(Boat).filter(Boat.id == boat_id, "
    "Boat.crew_id != crew_id).delete()",
}
TIED = {
    "in the search": "db.query(Boat).filter(Boat.id == boat_id, Boat.crew_id == crew_id).delete()",
    "in steps": "q = db.query(Boat).filter(Boat.crew_id == crew_id)"
    "|q = q.filter(Boat.id == boat_id)|q.delete()",
    "looked up first": "boat = db.query(Boat).filter_by(id=boat_id, crew_id=crew_id).first()"
    "|db.delete(boat)",
    "compared": "boat = db.get(Boat, boat_id)|if boat.crew_id != crew_id: raise HTTPException(404)"
    "|db.delete(boat)",
    "sql": "db.execute('DELETE FROM boats WHERE id = ? AND crew_id = ?', (boat_id, crew_id))",
    "the crew itself": "db.query(Crew).filter(Crew.id == crew_id).delete()",
    "what the crew has": "db.get(Crew, crew_id).boats.filter_by(id=boat_id).delete()",
}


@pytest.mark.parametrize("thing", LOOSE.values(), ids=LOOSE)
@pytest.mark.parametrize("check", CHECK.values(), ids=CHECK)
def test_a_crew_that_the_caller_names_says_nothing_about_another_thing(check, thing):
    found = door(f"{check}|{thing}", more=CREW)
    assert found.opens is A and "never looks at who is asking" in found.look


@pytest.mark.parametrize("thing", TIED.values(), ids=TIED)
@pytest.mark.parametrize("check", CHECK.values(), ids=CHECK)
def test_the_same_crew_in_the_check_and_in_the_search(check, thing):
    assert door(f"{check}|{thing}", more=CREW).opens is C


def test_the_crew_in_the_address_changes_nothing():
    url = "/crews/{crew_id}/boats/{boat_id}"
    assert door(f"{CHECK['orm']}|{TIED['in the search']}", url, CREW).opens is C
    assert door(f"{CHECK['orm']}|{LOOSE['by its own number']}", url, CREW).opens is A


@pytest.mark.parametrize(
    "crew",
    ["body.crew_id", "request.query_params['crew_id']", "request.headers.get('X-Crew')", "found"],
)
def test_where_the_caller_can_write_the_crew(crew):
    start = "found = int(body.crew_id)|" + CHECK["orm"].replace("== crew_id", f"== {crew}")
    more = "boat_id: int, body: Asked, request: Request,"
    assert door(f"{start}|{LOOSE['by its own number']}", more=more).opens is A
    tied = TIED["in the search"].replace("== crew_id", f"== {crew}")
    assert door(f"{start}|{tied}", more=more).opens is C


def test_a_boat_that_was_found_in_the_crew_ties_the_two_numbers():
    """And all that is found with only one of them afterwards belongs to that crew too."""
    boat = "boat = db.query(Boat).filter_by(id=boat_id, crew_id=crew_id).first()"
    tasks = "db.query(Task).filter(Task.boat_id == boat_id).delete()"
    for test in ("if not boat: raise HTTPException(404)", "if boat is None: raise Gone()"):
        assert door(f"{CHECK['orm']}|{boat}|{test}|{tasks}", more=CREW).opens is C
    # Nobody looks if it was found, or it can be found with one of the two alone.
    assert door(f"{CHECK['orm']}|{boat}|{tasks}", more=CREW).opens is A
    either = (
        "boat = db.query(Boat).filter((Boat.id == boat_id) OR (Boat.crew_id == crew_id)).first()"
    )
    refuse = "if not boat: raise HTTPException(404)"
    assert door(f"{CHECK['orm']}|{either}|{refuse}|{tasks}", more=CREW).opens is A


@pytest.mark.parametrize("state, opens", [("active", C), ("pending", A), ("invited", A)])
def test_who_only_asked_to_join_is_no_member(state, opens):
    check = CHECK["a role"].replace("user_id=me.id", f"user_id=me.id, status='{state}'")
    check = check.replace(" or m.role != 'captain'", "")
    assert door(f"{check}|{TIED['the crew itself']}", more=CREW).opens is opens


def test_two_different_crews_from_the_caller():
    """The check uses the crew in the body, and the search the one in the address."""
    check = CHECK["orm"].replace("== crew_id", "== body.crew_id")
    more = "crew_id: int, boat_id: int, body: Asked,"
    assert door(f"{check}|{TIED['in the search']}", more=more).opens is A


OF_THE_BOAT = "m = db.query(Membership).filter_by(crew_id=boat.crew_id, user_id=me.id).first()"


def test_the_crew_of_the_thing_itself():
    start = f"boat = db.get(Boat, boat_id)|{OF_THE_BOAT}|if not m: raise HTTPException(403)"
    assert door(f"{start}|db.delete(boat)", more="boat_id: int,").opens is C
    assert door(f"{start}|{LOOSE['by its own number']}", more="boat_id: int,").opens is C
    # A task with a number of its own can belong to any boat.
    tasks = "|db.query(Task).filter(Task.id == task_id).delete()"
    assert door(start + tasks, more="boat_id: int, task_id: int,").opens is A
    tied = "|db.query(Task).filter(Task.id == task_id, Task.boat_id == boat.id).delete()"
    assert door(start + tied, more="boat_id: int, task_id: int,").opens is C


def test_reading_changing_and_making_things():
    check, more = CHECK["orm"], "crew_id: int, boat_id: int, body: Asked,"
    read = "|boat = db.query(Boat).filter(Boat.id == boat_id).first()"
    assert door(f"{check}{read}|return boat", more=more, verb="get").opens is A
    seen = f"{check}{read}|if boat.crew_id != m.crew_id: raise HTTPException(404)|return boat"
    assert door(seen, more=more, verb="get").opens is C
    # To move somebody else's boat into the own crew
    move = f"{check}{read}|boat.crew_id = crew_id|db.commit()"
    assert door(move, more=more, verb="patch").opens is A
    into = "|db.query(Boat).filter(Boat.id == boat_id).update({'crew_id': crew_id})"
    assert door(check + into, more=more, verb="patch").opens is A
    into = "|db.execute('UPDATE boats SET crew_id = ? WHERE id = ?', (crew_id, boat_id))"
    assert door(check + into, more=more, verb="patch").opens is A
    new = "|db.add(Boat(name=body.name, crew_id=crew_id))|db.commit()"
    assert door(check + new, more=more, verb="post").opens is C


HELPERS = """
def member_of(db, crew, person):
    m = db.query(Membership).filter_by(crew_id=crew, user_id=person.id).first()
    if m is None:
        raise HTTPException(403)
    return m
def sink(db, number):
    db.query(Boat).filter(Boat.id == number).delete()
def sink_of(db, number, crew):
    db.query(Boat).filter(Boat.id == number, Boat.crew_id == crew).delete()
def place(crew_id: int, me=Depends(get_current_user), db=Depends(get_db)):
    return member_of(db, crew_id, me)
def own_boat(boat_id: int, me=Depends(get_current_user), db=Depends(get_db)):
    boat = db.get(Boat, boat_id)
    member_of(db, boat.crew_id, me)
    return boat
"""


@pytest.mark.parametrize(
    "arguments, body, opens",
    [
        (CREW, "member_of(db, crew_id, me)|sink(db, boat_id)", A),
        (CREW, "member_of(db, crew_id, me)|sink_of(db, boat_id, crew_id)", C),
        (CREW, "m = member_of(db, crew_id, me)|sink_of(db, boat_id, m.crew_id)", C),
        ("boat_id: int, seat=Depends(place),", "sink(db, boat_id)", A),
        ("boat_id: int, seat=Depends(place),", "sink_of(db, boat_id, seat.crew_id)", C),
        ("thing=Depends(own_boat),", "db.delete(thing)", C),
        ("task_id: int, x=Depends(own_boat),", "db.delete(db.get(Task, task_id))", A),
    ],
)
def test_the_check_and_the_act_in_helpers(arguments, body, opens):
    code = START + HELPERS + "@app.delete('/x')\n"
    code += (
        f"def page({arguments} me=Depends(get_current_user), db=Depends(get_db)):\n{lines(body)}"
    )
    (found,) = python.check(Repo(Path(), {"main.py": code}))
    assert found.opens is opens


def test_flask_with_the_crew_in_the_question():
    start = """
from flask import Flask, abort, request
from flask_login import current_user, login_required
app = Flask(__name__)
@app.route("/boats/<int:boat_id>", methods=["DELETE"])
@login_required
def sink(boat_id):
    crew_id = request.args.get("crew_id")
    m = Membership.query.filter_by(crew_id=crew_id, user_id=current_user.id).first()
    if not m:
        abort(403)
"""
    loose = "    db.session.delete(Boat.query.get(boat_id))\n"
    (found,) = python.check(Repo(Path(), {"app.py": start + loose}))
    assert found.opens is A
    tied = "    db.session.delete(Boat.query.filter_by(id=boat_id, crew_id=crew_id).first())\n"
    (found,) = python.check(Repo(Path(), {"app.py": start + tied}))
    assert found.opens is C


def test_each_way_with_its_own_crew():
    """Different people on each way is never sure. With the wrong crew it is worse than that."""
    first = "m = db.query(Membership).filter_by(crew_id=crew_id, user_id=me.id).first()"
    second = first.replace("crew_id=crew_id", "crew_id=other_id")
    refuse = "    if not m: raise HTTPException(403)"
    more = CREW + " other_id: int, move: bool,"
    code = "if move:|    {}|{}|    db.query(Boat).filter_by(id=boat_id, crew_id={}).delete()|else:"
    code += "|    {}|{}|    db.query(Boat).filter_by(id=boat_id, crew_id={}).delete()"
    right = code.format(first, refuse, "crew_id", second, refuse, "other_id")
    assert door(right, more=more).opens is U
    wrong = code.format(first, refuse, "crew_id", second, refuse, "crew_id")
    assert door(wrong, more=more).opens is A


def test_thousands_of_crews_stay_quick():
    lines = "".join(
        f"|if body.a{n} != body.a{n + 1}: raise HTTPException(404)"
        f"|db.query(Boat).filter(Boat.id == body.a{n}).delete()"
        for n in range(700)
    )
    start = time.monotonic()
    found = door(CHECK["orm"] + lines, more=CREW + "body: Asked,")
    assert time.monotonic() - start < 20 and found.opens in (A, U)


def test_a_role_in_the_whole_app_doesnt_need_the_crew():
    both = f"if me.role != 'admin': raise HTTPException(403)|{CHECK['orm']}"
    assert door(f"{both}|{LOOSE['by its own number']}", more=CREW).opens is C


@pytest.mark.parametrize(
    "column", ["invited_by", "invited_by_id", "created_by", "added_by_id", "approved_by"]
)
def test_who_made_the_row_is_no_member(column):
    check = f"m = db.query(Membership).filter_by(crew_id=crew_id, {column}=me.id).first()"
    for test in ("not m", "not m or m.role != 'captain'"):
        body = f"{check}|if {test}: raise HTTPException(403)|{TIED['the crew itself']}"
        assert door(body, more=CREW).opens is not C
