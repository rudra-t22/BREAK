import streamlit as st

from lib.backend import require_user, supabase

user = require_user()
st.title("Kind wall")
st.caption("Leave a kind line for other writers.")

with st.form("post", clear_on_submit=True):
    nickname = st.text_input("Nickname", max_chars=30)
    line = st.text_input("Your line", max_chars=200)
    if st.form_submit_button("Post") and line.strip():
        supabase().table("wall_posts").insert({"user_id": user.id, "nickname": nickname, "line": line}).execute()

posts = supabase().table("wall_posts").select("nickname, line").order("id", desc=True).limit(30).execute()
for post in posts.data:
    card = f"<div class='card'><b>{post['nickname']}</b><br>{post['line']}</div>"
    st.markdown(card, unsafe_allow_html=True)
