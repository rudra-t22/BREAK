import streamlit as st

uploaded = st.file_uploader("File", type=["png", "jpg"])
if uploaded:
    with open("photo.png", "wb") as out:
        out.write(uploaded.getbuffer())
