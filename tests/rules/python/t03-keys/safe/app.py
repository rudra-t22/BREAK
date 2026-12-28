import os

import openai
from flask import Flask

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.secret_key = os.getenv("SECRET_KEY")
client = openai.OpenAI(api_key=os.environ["OPENAI_API_KEY"])
example = "sk-your-key-here"
SECRET_KEY = ""
