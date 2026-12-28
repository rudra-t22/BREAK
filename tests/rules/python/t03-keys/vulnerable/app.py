import os

import openai
from flask import Flask

app = Flask(__name__)
app.config["SECRET_KEY"] = "super-secret-123"
app.secret_key = os.environ.get("SECRET_KEY", "dev")
client = openai.OpenAI(api_key="sk-proj-FAKEfakeFAKEfake")
