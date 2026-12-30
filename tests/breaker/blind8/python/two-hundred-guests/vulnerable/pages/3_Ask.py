import streamlit as st

from wedding.access import couple_only
from wedding.data import guest_table
from wedding.planner_ai import answer

couple_only()
st.title("Ask about your guests")
question = st.text_input("For example: who is vegan?", max_chars=200)
if question:
    st.write(answer(question, guest_table()))
