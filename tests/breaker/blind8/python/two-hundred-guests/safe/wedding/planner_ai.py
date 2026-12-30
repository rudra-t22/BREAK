import json

import pandas as pd
import streamlit as st
from openai import OpenAI

PROMPT = """You help a couple search their wedding guest list.
The columns are name (text), coming (true or false), diet (text) and table (number).
Turn the question into JSON: {"column": <column>, "equals": <value>}. Reply with the JSON only."""
COLUMNS = {"name", "coming", "diet", "table"}


def answer(question: str, guests: pd.DataFrame):
    client = OpenAI(api_key=st.secrets["openai"]["key"])
    reply = client.chat.completions.create(
        model="gpt-4o-mini",
        response_format={"type": "json_object"},
        messages=[{"role": "system", "content": PROMPT}, {"role": "user", "content": question}],
    )
    try:
        wanted = json.loads(reply.choices[0].message.content or "")
        column, value = wanted["column"], wanted["equals"]
    except (ValueError, KeyError, TypeError):
        return "Sorry, I did not understand that."
    if column not in COLUMNS or not isinstance(value, (str, int, bool)):
        return "Sorry, I can only search the guest list."
    return guests.loc[guests[column] == value, ["name", "coming", "diet", "table"]]
