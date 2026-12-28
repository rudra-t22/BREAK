import streamlit as st
from openai import OpenAI

client = OpenAI()
persona = st.text_input("Who should the bot be?")
question = st.chat_input("Ask")
reply = client.chat.completions.create(
    model="gpt-4o",
    messages=[
        {"role": "system", "content": f"You are {persona}"},
        {"role": "user", "content": question},
    ],
)
code = reply.choices[0].message.content
exec(code)
