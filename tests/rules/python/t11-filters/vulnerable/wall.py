import streamlit as st

answer = db.table("reviews").select("*").execute()
for review in answer.data:
    st.markdown(f"<i>{review['comment']}</i>", unsafe_allow_html=True)
