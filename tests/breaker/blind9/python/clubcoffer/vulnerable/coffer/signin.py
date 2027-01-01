import streamlit as st

from coffer import db, passcode


def render():
    st.title("Club Coffer")
    enter, join = st.tabs(["Sign in", "Join"])
    with enter:
        email = st.text_input("Email", key="signin_email").strip().lower()
        if st.button("Send me a code") and email:
            if db.first("SELECT email FROM people WHERE email = ?", (email,)):
                passcode.send(email)
            st.info("If you are a member, a code is on its way.")
        typed = st.text_input("Code").strip()
        if st.button("Sign in") and email and typed:
            if passcode.check(email, typed):
                st.session_state["person"] = db.first("SELECT * FROM people WHERE email = ?", (email,))
                st.rerun()
            st.error("That code did not work.")
    with join:
        with st.form("join"):
            name = st.text_input("Your name")
            new_email = st.text_input("Your email").strip().lower()
            position = st.selectbox("Position", ["member", "treasurer"])
            if st.form_submit_button("Join") and name and new_email:
                if db.first("SELECT email FROM people WHERE email = ?", (new_email,)):
                    st.error("Already registered.")
                else:
                    db.run(
                        "INSERT INTO people (email, name, position) VALUES (?, ?, ?)", (new_email, name, position)
                    )
                    st.success("Welcome. Sign in with a code.")
