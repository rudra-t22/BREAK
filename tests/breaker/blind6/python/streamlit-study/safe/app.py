import os
import uuid
from pathlib import Path

import streamlit as st
from openai import OpenAI

st.set_page_config(page_title="Study Buddy", page_icon="📚")

client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])

UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)

st.title("Study Buddy")
name = st.text_input("Your name")
subject = st.text_input("What are you studying?")

if name:
    st.subheader(f"Welcome, {name}!")

st.markdown("<style>.stButton button { border-radius: 8px; }</style>", unsafe_allow_html=True)

notes = st.file_uploader("Upload your notes", type=["txt", "md"])
if notes is not None:
    if notes.size > 1_000_000:
        st.error("Notes must be under 1 MB")
        st.stop()
    suffix = ".md" if notes.name.endswith(".md") else ".txt"
    with open(UPLOAD_DIR / f"{uuid.uuid4()}{suffix}", "wb") as f:
        f.write(notes.getbuffer())
    st.success("Saved")

question = st.chat_input("Ask a question")
if question:
    st.chat_message("user").write(question)
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": "You are a tutor. Explain simply."},
            {"role": "user", "content": f"Subject: {subject}\n\n{question}"},
        ],
    )
    st.chat_message("assistant").write(response.choices[0].message.content)
