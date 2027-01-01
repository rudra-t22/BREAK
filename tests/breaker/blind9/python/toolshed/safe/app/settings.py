import os

from dotenv import load_dotenv

load_dotenv()

JWT_SECRET = os.environ["JWT_SECRET"]
DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./toolshed.db")
TOKEN_MINUTES = 60
