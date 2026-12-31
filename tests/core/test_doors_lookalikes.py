"""More ways to write a check, and code that looks like a check. Each was first tried on BREAK
without a rule for it: that shows what BREAK understands, and not only what it was made for."""

from pathlib import Path

import pytest

from breaksec.doors import Opens, python
from breaksec.models import Repo

E, A, C, U = Opens.EVERYONE, Opens.ACCOUNT, Opens.CERTAIN, Opens.UNSURE
CHECKED = "jwt.decode(tok, KEY, algorithms=['RS256'])"
UNCHECKED = [
    "jwt.decode(tok, options={'verify_signature': False})",
    "jwt.get_unverified_claims(tok)",
    "json.loads(b64decode(tok))",
    "{'sub': tok}",
]


def first(files: dict[str, str] | str):
    files = files if isinstance(files, dict) else {"main.py": files}
    return python.check(Repo(Path(), files))[0]


# name -> (who can open it, who if nobody uses a second way in), and the code
UNDERSTOOD = {
    "tuple result who": (
        (A, None),
        """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()

def check(req):
  tok = req.headers.get('authorization')
  if not tok: return None, 'missing'
  try: return jwt.decode(tok, KEY, algorithms=['RS256']), None
  except jwt.PyJWTError as e: return None, str(e)
def guard(request: Request):
  who, err = check(request)
  if who is None: raise HTTPException(401, err)
  return who

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    ),
    "own exception": (
        (A, None),
        """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()

class NotSignedIn(Exception): pass
@app.exception_handler(NotSignedIn)
def h(r, e): return JSONResponse({}, 401)
def guard(request: Request):
  tok = request.cookies.get('sid')
  try: claims = jwt.decode(tok, KEY, algorithms=['RS256'])
  except jwt.InvalidTokenError: raise NotSignedIn()
  return claims['sub']

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    ),
    "dev header, env": (
        (U, A),
        """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()

class Auth:
  def __init__(self, dev=False): self.dev = dev
  async def __call__(self, request: Request):
    if self.dev or os.environ.get('ENV') == 'local':
      return {'sub': 'dev'}
    tok = request.headers['authorization']
    return jwt.decode(tok, KEY, algorithms=['RS256'])
guard = Auth(dev=settings.DEV)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    ),
    "scopes in security": (
        (C, None),
        """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()

def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def need(scope):
  async def inner(u=Depends(user)):
    granted = u.get('scope', '').split()
    if scope not in granted: raise HTTPException(403)
    return u
  return inner
guard = need('reports:read')

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    ),
    "membership exists()": (
        (C, None),
        """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()

def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(crew_id: int, u=Depends(user), db=Depends(get_db)):
  mine = exists().where(CrewMember.crew_id == crew_id, CrewMember.user_id == u['sub'])
  ok = db.query(mine).scalar()
  if not ok: raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    ),
    "membership count": (
        (C, None),
        """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()

def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(crew_id: int, u=Depends(user), db=Depends(get_db)):
  n = db.query(CrewMember).filter_by(crew_id=crew_id, user_id=u['sub']).count()
  if n == 0: raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    ),
    "membership next()": (
        (C, None),
        """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()

def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(crew_id: int, u=Depends(user)):
  crew = crews.get(crew_id)
  me = next((m for m in crew.members if m.user_id == u['sub']), None)
  if me is None or me.role != 'owner': raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    ),
    "flask class view decorator token": (
        (A, None),
        """\
import jwt
from flask import Flask, g, session, request, redirect, abort, url_for
app = Flask(__name__)

def verify():
  tok = request.headers.get('Authorization', '').replace('Bearer ', '')
  try: g.jwt = jwt.decode(tok, KEY, algorithms=['RS256'])
  except jwt.PyJWTError: abort(401)
def guard(f):
  def w(*a, **k):
    verify()
    return f(*a, **k)
  return w

@app.get('/x')
@guard
def x():
  return 'x'
""",
    ),
    "flask roles from session user": (
        (C, None),
        """\
import jwt
from flask import Flask, g, session, request, redirect, abort, url_for
app = Flask(__name__)

def current():
  uid = session.get('uid')
  return db.session.get(User, uid) if uid else None
def guard(f):
  def w(*a, **k):
    me = current()
    if not me: return redirect(url_for('login'))
    if not me.is_staff: abort(403)
    return f(*a, **k)
  return w

@app.get('/x')
@guard
def x():
  return 'x'
""",
    ),
    "header trusted user": (
        (U, None),
        """\
import jwt
from flask import Flask, g, session, request, redirect, abort, url_for
app = Flask(__name__)

def current():
  uid = request.headers.get('X-User')
  return db.session.get(User, uid) if uid else None
def guard(f):
  def w(*a, **k):
    if not current(): abort(401)
    return f(*a, **k)
  return w

@app.get('/x')
@guard
def x():
  return 'x'
""",
    ),
    "unverified supabase claims": (
        (U, None),
        """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()

def claims(authorization: str = Header()):
  part = authorization.split('.')[1]
  return json.loads(base64.urlsafe_b64decode(part + '=='))
def guard(c=Depends(claims)):
  if c.get('role') != 'admin': raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    ),
    "session table": (
        (A, None),
        """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()

def guard(request: Request, db=Depends(get_db)):
  sid = request.cookies.get('sid')
  s = db.query(Session).filter(Session.token == sid, Session.expires > now()).first()
  if not s: raise HTTPException(401)
  return s.user

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    ),
    "owner or admin": (
        (A, None),
        """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()

def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(doc_id: int, u=Depends(user), db=Depends(get_db)):
  doc = db.get(Doc, doc_id)
  if doc.owner_id == u['sub'] or u.get('role') == 'admin': return doc
  raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    ),
    "contextvar": (
        (A, None),
        """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()

who = ContextVar('who', default=None)
@app.middleware('http')
async def m(request, call_next):
  tok = request.headers.get('authorization')
  try: who.set(jwt.decode(tok, KEY, algorithms=['RS256']))
  except Exception: who.set(None)
  return await call_next(request)
def guard():
  u = who.get()
  if u is None: raise HTTPException(401)
  return u

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    ),
    "match statement": (
        (A, None),
        """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()

def look(tok):
  try: return jwt.decode(tok, KEY, algorithms=['RS256'])
  except Exception: return None
def guard(authorization: str = Header('')):
  match look(authorization):
    case None: raise HTTPException(401)
    case claims: return claims

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    ),
    "role int enum": (
        (C, None),
        """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()

class Role(IntEnum):
  USER = 1
  ADMIN = 5
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(u=Depends(user)):
  if u['role'] < Role.ADMIN: raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    ),
    "abstract provider": (
        (A, None),
        {
            "auth/base.py": """\
from abc import ABC, abstractmethod
class Provider(ABC):
  @abstractmethod
  async def identify(self, request): ...
""",
            "auth/__init__.py": """\
""",
            "auth/oidc.py": """\
import jwt
from .base import Provider
class Oidc(Provider):
  def __init__(self, cfg): self.cfg = cfg
  async def identify(self, request):
    tok = request.headers.get('authorization', '')[7:]
    try:
      return jwt.decode(tok, KEY, algorithms=['RS256'])
    except jwt.PyJWTError:
      return None
""",
            "deps.py": """\
from fastapi import *
from auth.base import Provider
from auth.oidc import Oidc
def provider() -> Provider: return Oidc(conf)
async def me(request: Request, p: Provider = Depends(provider)):
  found = await p.identify(request)
  if found is None: raise HTTPException(status_code=401)
  return found
""",
            "main.py": """\
from fastapi import *
from deps import me
app=FastAPI()
@app.get('/x')
def x(w=Depends(me)): return 1
""",
        },
    ),
    "app.state service": (
        (A, None),
        {
            "main.py": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
class Auth:
  def who(self, tok):
    try: return jwt.decode(tok, KEY, algorithms=['RS256'])
    except Exception: return None
@app.on_event('startup')
def s(): app.state.auth = Auth()
def guard(request: Request):
  u = request.app.state.auth.who(request.headers.get('authorization'))
  if not u: raise HTTPException(401)
  return u

@app.get('/x')
def x(w=Depends(guard)):
  return 1
"""
        },
    ),
    "django decorator token": (
        (A, None),
        {
            "urls.py": """\
from django.urls import path
import views
urlpatterns=[path('x/', views.x)]
""",
            "views.py": """\
import jwt
from functools import wraps
from django.http import JsonResponse
def need(view):
  @wraps(view)
  def inner(request, *a, **k):
    tok = request.META.get('HTTP_AUTHORIZATION', '')[7:]
    try:
      request.claims = jwt.decode(tok, KEY, algorithms=['RS256'])
    except jwt.PyJWTError:
      return JsonResponse({}, status=401)
    return view(request, *a, **k)
  return inner
@need
def x(request): return JsonResponse({})
""",
        },
    ),
    "flask team decorator": (
        (C, None),
        {
            "main.py": """\
import jwt
from flask import Flask, g, session, request, redirect, abort, url_for
app = Flask(__name__)
def guard(f):
  def w(crew_id, *a, **k):
    if 'uid' not in session: abort(401)
    m = Membership.query.filter_by(crew_id=crew_id, user_id=session['uid']).first_or_404()
    if m.role not in ('owner', 'admin'): abort(403)
    return f(crew_id, *a, **k)
  return w
@app.get('/x/<crew_id>')
@guard
def x(crew_id): return 'x'
"""
        },
    ),
    "flask permission enum set": (
        (C, None),
        {
            "main.py": """\
import jwt
from flask import Flask, g, session, request, redirect, abort, url_for
app = Flask(__name__)
def need(*perms):
  def deco(f):
    def w(*a, **k):
      uid = session.get('uid')
      if not uid: abort(401)
      u = User.query.get(uid)
      if not set(perms).issubset(u.permissions): abort(403)
      return f(*a, **k)
    return w
  return deco
@app.get('/x')
@need('a.read')
def x(): return 'x'
"""
        },
    ),
    "firebase custom claims": (
        (C, None),
        {
            "main.py": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
from firebase_admin import auth
def me(authorization: str = Header()):
  try: return auth.verify_id_token(authorization[7:])
  except Exception as e: raise HTTPException(401) from e
def guard(u: dict = Depends(me)):
  if not u.get('admin', False): raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
"""
        },
    ),
    "supabase get_user": (
        (A, None),
        {
            "main.py": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def guard(authorization: str = Header()):
  try:
    res = supabase.auth.get_user(authorization.split(' ')[1])
  except Exception:
    raise HTTPException(401)
  if not res or not res.user: raise HTTPException(401)
  return res.user

@app.get('/x')
def x(w=Depends(guard)):
  return 1
"""
        },
    ),
    "api key table": (
        (A, None),
        {
            "main.py": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
async def guard(x_api_key: str = Header(), db=Depends(get_db)):
  h = hashlib.sha256(x_api_key.encode()).hexdigest()
  search = select(ApiKey).where(ApiKey.hash == h, ApiKey.revoked == False)
  row = (await db.execute(search)).scalar_one_or_none()
  if row is None: raise HTTPException(401)
  return row

@app.get('/x')
def x(w=Depends(guard)):
  return 1
"""
        },
    ),
    "env token list": (
        (C, None),
        {
            "main.py": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
KEYS = set(os.environ['KEYS'].split(','))
def guard(x_api_key: str = Header()):
  if x_api_key not in KEYS: raise HTTPException(401)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
"""
        },
    ),
    "policy service": (
        (C, None),
        {
            "main.py": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
class Policy:
  RULES = {'close': {'admin'}}
  def allows(self, user, action): return user['role'] in self.RULES[action]
policy = Policy()
def me(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(u=Depends(me)):
  if not policy.allows(u, 'close'): raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
"""
        },
    ),
    "actor object": (
        (A, None),
        {
            "main.py": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
@dataclass
class Actor:
  sub: str
  roles: list
class Tokens:
  def __init__(self, key): self.key = key
  def parse(self, tok):
    c = jwt.decode(tok, KEY, algorithms=['RS256'])
    return Actor(sub=c['sub'], roles=c.get('roles', []))
tokens = Tokens(settings.KEY)
def guard(request: Request):
  h = request.headers.get('Authorization')
  if not h: raise HTTPException(401)
  try: return tokens.parse(h.removeprefix('Bearer '))
  except jwt.InvalidTokenError: raise HTTPException(401)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
"""
        },
    ),
    "actor roles": (
        (C, None),
        {
            "main.py": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
@dataclass
class Actor:
  sub: str
  roles: list
class Tokens:
  def parse(self, tok):
    c = jwt.decode(tok, KEY, algorithms=['RS256'])
    return Actor(sub=c['sub'], roles=c.get('roles', []))
tokens = Tokens()
def me(request: Request):
  h = request.headers.get('Authorization')
  if not h: raise HTTPException(401)
  return tokens.parse(h.removeprefix('Bearer '))
def guard(a: Actor = Depends(me)):
  if 'auditor' not in a.roles: raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
"""
        },
    ),
    "bypass in helper cls": (
        (U, A),
        {
            "main.py": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
class Tokens:
  def __init__(self, cfg): self.cfg = cfg
  def parse(self, tok):
    if self.cfg.skip_auth: return {'sub': 'local'}
    return jwt.decode(tok, KEY, algorithms=['RS256'])
tokens = Tokens(settings)
def guard(authorization: str = Header('')):
  try: return tokens.parse(authorization)
  except Exception: raise HTTPException(401)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
"""
        },
    ),
    "magic token": (
        (U, A),
        {
            "main.py": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def guard(authorization: str = Header('')):
  tok = authorization
  if tok == 'dev-token': return {'sub': 'dev'}
  try: return jwt.decode(tok, KEY, algorithms=['RS256'])
  except Exception: raise HTTPException(401)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
"""
        },
    ),
}


@pytest.mark.parametrize("name", UNDERSTOOD)
def test_other_ways_to_write_a_check(name):
    wanted, files = UNDERSTOOD[name]
    door = first(files)
    assert (door.opens, door.otherwise) == wanted


def files_of(name: str) -> dict[str, str]:
    files = UNDERSTOOD[name][1]
    return files if isinstance(files, dict) else {"main.py": files}


WITH_TOKEN = [n for n in UNDERSTOOD if any(CHECKED in x for x in files_of(n).values())]


@pytest.mark.parametrize("wrong", UNCHECKED)
@pytest.mark.parametrize("name", WITH_TOKEN)
def test_nothing_is_proven_by_a_token_that_nobody_checks(name, wrong):
    files = files_of(name)
    door = first({path: text.replace(CHECKED, wrong) for path, text in files.items()})
    assert door.opens in (E, U)
    assert door.at_least in (None, E)


# Here an account may be needed, but surely no role.
NO_ROLE = {
    "own order, type": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(id: int, u=Depends(user), db=Depends(get_db)):
  o = db.query(Order).filter_by(id=id, user_id=u['sub']).first()
  if not o: raise HTTPException(404)
  if o.type != 'gift': raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "own team id": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(u=Depends(user), db=Depends(get_db)):
  o = db.query(CrewMember).filter_by(crew_id=u['crew_id'], user_id=u['sub']).first()
  if not o: raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "member of any": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(u=Depends(user), db=Depends(get_db)):
  o = db.query(CrewMember).filter_by(user_id=u['sub']).first()
  if not o: raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "body permissions": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(b: Asked, u=Depends(user)):
  if not set(b.permissions) <= u['permissions']: raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "wrong way subset": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(u=Depends(user)):
  if not set(u['permissions']) <= {'a','b'}: raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "list of rows": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(t: int, u=Depends(user), db=Depends(get_db)):
  o = db.query(CrewMember).filter_by(crew_id=t, user_id=u['sub']).all()
  if o is None: raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "swallowed role": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(u=Depends(user)):
  try:
    if u['role'] != 'admin': raise HTTPException(403)
  except Exception: log()
  return u

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "role only logs": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(u=Depends(user)):
  if u['role'] != 'admin': print('no')
  return u

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "role if header": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(request: Request, u=Depends(user)):
  if request.headers.get('x') and u['role'] != 'admin': raise HTTPException(403)
  return u

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "other membership": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(t: int, who: str, u=Depends(user), db=Depends(get_db)):
  o = db.query(CrewMember).filter_by(crew_id=t, user_id=who).first()
  if not o or o.role != 'owner': raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "invited by me": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(t: int, u=Depends(user), db=Depends(get_db)):
  o = db.query(CrewMember).filter_by(crew_id=t, approved_by=u['sub']).first()
  if not o or o.role != 'owner': raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "sql or": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(t: int, u=Depends(user), db=Depends(get_db)):
  o = db.fetchrow(
    'SELECT * FROM crew_members WHERE crew_id = $1 AND user_id = $2 OR public', t, u['sub'])
  if not o: raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "sql other user": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(t: int, w: str, u=Depends(user), db=Depends(get_db)):
  o = db.fetchrow('SELECT * FROM crew_members WHERE crew_id = $2 AND user_id = $1', w, u['sub'])
  if not o: raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "new member": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(t: int, u=Depends(user), db=Depends(get_db)):
  o = CrewMember(crew_id=t, user_id=u['sub'])
  db.add(o)
  if not o: raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "get or create": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def find(db, t, w):
  o = db.query(CrewMember).filter_by(crew_id=t, user_id=w).first()
  if not o:
    o = CrewMember(crew_id=t, user_id=w)
    db.add(o)
  return o
def guard(t: int, u=Depends(user), db=Depends(get_db)):
  o = find(db, t, u['sub'])
  if not o: raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "reassigned role": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(b: Asked, u=Depends(user)):
  role = u['role']
  if b.role: role = b.role
  if role != 'admin': raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "role or body": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(b: Asked, u=Depends(user)):
  role = b.role or u['role']
  if role != 'admin': raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "merged dict": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(b: Asked, u=Depends(user)):
  who = {**u, **b.dict()}
  if who['role'] != 'admin': raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "dict update": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(b: dict, u=Depends(user)):
  u.update(b)
  if u['role'] != 'admin': raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "attr set": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(b: Asked, u=Depends(user)):
  u.role = b.role
  if u.role != 'admin': raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "any of nothing": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(u=Depends(user)):
  if any(r != 'admin' for r in u['roles']): raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "role in body list": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def user(authorization: str = Header()):
  tok = authorization
  return jwt.decode(tok, KEY, algorithms=['RS256'])
def guard(b: Asked, u=Depends(user)):
  if u['role'] not in b.roles: raise HTTPException(403)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
}


@pytest.mark.parametrize("name", NO_ROLE)
def test_code_that_looks_like_a_role(name):
    door = first(NO_ROLE[name])
    assert door.opens in (A, U)
    assert door.otherwise is not C


# And here somebody gets in without a login.
NO_LOGIN = {
    "fallback user": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def look(tok):
  try: return jwt.decode(tok, KEY, algorithms=['RS256'])
  except Exception: return {'sub': None}
def guard(authorization: str = Header()):
  u = look(authorization)
  if not u: raise HTTPException(401)
  return u

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "false for none": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def look(tok):
  try: return jwt.decode(tok, KEY, algorithms=['RS256'])
  except Exception: return False
def guard(authorization: str = Header()):
  u = look(authorization)
  if u is None: raise HTTPException(401)
  return u

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "field overwritten": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
@app.middleware('http')
async def m(request, call_next):
  tok = request.headers.get('authorization')
  try: request.state.u = jwt.decode(tok, KEY, algorithms=['RS256'])
  except Exception: request.state.u = {'sub': 'guest'}
  return await call_next(request)
def guard(request: Request):
  if not request.state.u: raise HTTPException(401)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "header after token": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
@app.middleware('http')
async def m(request, call_next):
  tok = request.headers.get('authorization')
  other = {'sub': request.headers.get('x-u')}
  request.state.u = jwt.decode(tok, KEY, algorithms=['RS256']) if tok else other
  return await call_next(request)
def guard(request: Request):
  if not request.state.u: raise HTTPException(401)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "loop user": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def guard(authorization: str = Header()):
  u = {'sub':'x'}
  for tok in authorization.split(','):
    try: u = jwt.decode(tok, KEY, algorithms=['RS256'])
    except Exception: continue
  if not u: raise HTTPException(401)

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
    "setting name in row": """\
import os, jwt
from fastapi import *
from config import settings, conf
app = FastAPI()
def guard(id: int, request: Request, db=Depends(get_db)):
  board = db.get(Board, id)
  if board.settings.public: return board
  tok = request.headers['authorization']
  return jwt.decode(tok, KEY, algorithms=['RS256'])

@app.get('/x')
def x(w=Depends(guard)):
  return 1
""",
}


@pytest.mark.parametrize("name", NO_LOGIN)
def test_code_that_looks_like_a_login(name):
    door = first(NO_LOGIN[name])
    assert (door.opens, door.at_least) == (U, E)
