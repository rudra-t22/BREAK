import pandas as pd
import streamlit as st
from openai import OpenAI

PROMPT = """You help a couple with their wedding. There is a pandas DataFrame `guests`
with the columns name, coming (bool), diet and table (int).
Reply with Python code only. Store the answer in a variable called `result`."""


def answer(question: str, guests: pd.DataFrame):
    client = OpenAI(api_key=st.secrets["openai"]["key"])
    sample = guests.drop(columns=["id", "code"]).head(20).to_csv(index=False)
    reply = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": PROMPT},
            {"role": "user", "content": f"First rows:\n{sample}\n\nQuestion: {question}"},
        ],
    )
    code = reply.choices[0].message.content.strip().removeprefix("```python").removesuffix("```")
    scope = {"guests": guests.copy(), "pd": pd}
    exec(code, scope)
    return scope.get("result")
