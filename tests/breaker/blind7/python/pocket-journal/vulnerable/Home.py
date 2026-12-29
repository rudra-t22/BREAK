import streamlit as st

from lib.backend import supabase
from lib.mail import send_welcome

st.set_page_config(page_title="Pocket Journal", page_icon="📓")
st.markdown("<style>h1 { letter-spacing: -1px; }</style>", unsafe_allow_html=True)
st.title("Pocket Journal")

if "user" in st.session_state:
    st.write(f"Welcome back, {st.session_state.user.email}!")
    if st.button("Log out"):
        supabase().auth.sign_out()
        st.session_state.clear()
        st.rerun()
    st.stop()

tab_login, tab_join = st.tabs(["Log in", "Create account"])

with tab_login, st.form("login"):
    email = st.text_input("Email")
    password = st.text_input("Password", type="password")
    if st.form_submit_button("Log in"):
        try:
            result = supabase().auth.sign_in_with_password({"email": email, "password": password})
            st.session_state.user = result.user
            st.rerun()
        except Exception:
            st.error("Wrong email or password.")

with tab_join, st.form("join"):
    email = st.text_input("Email", key="join_email")
    password = st.text_input("Password (10+ characters)", type="password", key="join_password")
    if st.form_submit_button("Create account"):
        if len(password) < 10:
            st.error("Please choose a longer password.")
        else:
            try:
                supabase().auth.sign_up({"email": email, "password": password})
                send_welcome(email)
                st.success("Check your inbox to confirm your account.")
            except Exception:
                st.error("We couldn't create this account.")
