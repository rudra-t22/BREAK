import html

import streamlit as st

answer = db.table("reviews").select("*").execute()
for review in answer.data:
    st.markdown(f"<i>{html.escape(review['comment'])}</i>", unsafe_allow_html=True)
    st.markdown(f"<i>{review['comment']}</i>")
    st.markdown(f"<b>{review['id']}</b>", unsafe_allow_html=True)
