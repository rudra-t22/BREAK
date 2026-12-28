import streamlit as st

uploaded = st.file_uploader("File")
if uploaded:
    with open(uploaded.name, "wb") as out:
        out.write(uploaded.getbuffer())
