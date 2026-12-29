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

# The model only picks one of these names; our own code does the calculation
CALCULATIONS = {
    "average": lambda moods: round(moods.mean(), 1),
    "best": lambda moods: int(moods.max()),
    "worst": lambda moods: int(moods.min()),
    "entries": lambda moods: len(moods),
}

question = st.text_input("Ask something about your moods", placeholder="What was my average mood?")
if question:
    choice = ask(
        "Which calculation answers the question about somebody's moods? "
        "Reply with one word: average, best, worst or entries.",
        question,
    ).lower()
    if choice in CALCULATIONS:
        st.metric(choice.capitalize(), CALCULATIONS[choice](df["mood"]))
    else:
        st.write("I can only tell you your average, best or worst mood, or the number of entries.")
