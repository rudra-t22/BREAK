import random

import streamlit as st

from wedding.access import couple_only
from wedding.data import database, guest_table

couple_only()
st.title("Guest list")

with st.form("new", clear_on_submit=True):
    name = st.text_input("Name")
    table = st.number_input("Table", min_value=1, max_value=25, step=1)
    if st.form_submit_button("Invite") and name.strip():
        code = str(random.randint(1000, 9999))
        database().collection("guests").add(
            {"name": name.strip(), "table": int(table), "code": code, "coming": False, "diet": ""}
        )
        st.success(f"Write this code on the invitation: {code}")

st.dataframe(guest_table().drop(columns="id"), hide_index=True)
