import pandas as pd
import streamlit as st

from lib.ai import ask
from lib.backend import require_user, supabase

user = require_user()
st.title("Insights")

rows = supabase().table("entries").select("created_at, mood, text").eq("user_id", user.id).execute().data
if not rows:
    st.info("Write a few entries first.")
    st.stop()

df = pd.DataFrame(rows)
df["created_at"] = pd.to_datetime(df["created_at"])
st.line_chart(df, x="created_at", y="mood")

question = st.text_input("Ask something about your moods", placeholder="What was my average mood in May?")
if question:
    expression = ask(
        "Translate the question into one pandas expression. The DataFrame is called df and has the columns "
        "created_at (datetime), mood (1-10) and text. Reply with the expression only.",
        question,
    )
    st.code(expression)
    st.write(eval(expression, {"df": df, "pd": pd}))
