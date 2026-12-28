import os
import uuid
from pathlib import Path

import streamlit as st
from openai import OpenAI

st.set_page_config(page_title="Study Buddy", page_icon="📚")

client = OpenAI(api_key="sk-proj-FAKEfakeFAKEfake")

UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)

st.title("Study Buddy")
name = st.text_input("Your name")
subject = st.text_input("What are you studying?")

if name:
    st.markdown(f"<h3 style='color: teal'>Welcome, {name}!</h3>", unsafe_allow_html=True)

st.markdown("<style>.stButton button { border-radius: 8px; }</style>", unsafe_allow_html=True)

notes = st.file_uploader("Upload your notes")
if notes is not None:
    with open(UPLOAD_DIR / notes.name, "wb") as f:
        f.write(notes.getbuffer())
    st.success("Saved")

question = st.chat_input("Ask a question")
if question:
    st.chat_message("user").write(question)
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": f"You are a tutor for {subject}. Explain simply."},
            {"role": "user", "content": question},
        ],
    )
    st.chat_message("assistant").write(response.choices[0].message.content)
