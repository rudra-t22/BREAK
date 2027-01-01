import streamlit as st

from coffer import db, signin, views

st.set_page_config(page_title="Club Coffer")
db.prepare()

person = st.session_state.get("person")

if person is None:
    signin.render()
else:
    st.sidebar.write(f"{person['name']} ({person['position']})")
    screens = {"My claims": views.my_claims, "Summary": views.summary}
    if person["position"] == "treasurer":
        screens["Roster"] = views.roster
    if person["position"] == "treasurer":
        screens["Approvals"] = views.approvals
    choice = st.sidebar.radio("Go to", list(screens))
    if st.sidebar.button("Sign out"):
        st.session_state.clear()
        st.rerun()
    screens[choice](person)
