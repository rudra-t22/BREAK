import streamlit as st


def couple_only() -> None:
    """Stops the page unless one of the two hosts is logged in with Google."""
    if not st.user.is_logged_in:
        st.button("Log in", on_click=st.login)
        st.stop()
    if not st.user.get("email_verified") or st.user.email not in st.secrets["hosts"]["emails"]:
        st.error("This page is for the couple.")
        st.stop()
