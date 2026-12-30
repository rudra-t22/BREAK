import streamlit as st

from wedding.access import couple_only
from wedding.data import database, guest_table

couple_only()
st.title("Who sits where")

guests = guest_table()
edited = st.data_editor(guests[["id", "name", "table"]], disabled=["id", "name"], hide_index=True)
if st.button("Save tables"):
    for row in edited.itertuples():
        database().collection("guests").document(row.id).update({"table": int(row.table)})
    st.success("Saved")
