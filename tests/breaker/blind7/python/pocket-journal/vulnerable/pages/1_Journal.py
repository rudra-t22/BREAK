import streamlit as st

from lib.backend import require_user, supabase

user = require_user()
st.title("My journal")

with st.form("entry", clear_on_submit=True):
    text = st.text_area("What happened today?", max_chars=3000)
    mood = st.slider("Mood", 1, 10, 5)
    if st.form_submit_button("Save") and text.strip():
        supabase().table("entries").insert({"user_id": user.id, "text": text, "mood": mood}).execute()

entries = (
    supabase().table("entries").select("*").eq("user_id", user.id).order("created_at", desc=True).limit(50).execute()
)
for entry in entries.data:
    with st.container(border=True):
        st.caption(f"{entry['created_at'][:10]}, mood {entry['mood']}")
        st.text(entry["text"])
