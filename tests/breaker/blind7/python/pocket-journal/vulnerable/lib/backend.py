import os

import streamlit as st
from dotenv import load_dotenv
from supabase import create_client

load_dotenv()


def supabase():
    """One client per visitor, because the client remembers who is logged in."""
    if "supabase" not in st.session_state:
        st.session_state.supabase = create_client(os.environ["SUPABASE_URL"], os.environ["SUPABASE_ANON_KEY"])
    return st.session_state.supabase


def require_user():
    if "user" not in st.session_state:
        st.info("Please log in on the Home page first.")
        st.stop()
    return st.session_state.user
