import streamlit as st

question = st.chat_input("Ask")
reply = client.chat.completions.create(
    model="gpt-4o",
    messages=[
        {"role": "system", "content": "You are a helpful tutor."},
        {"role": "user", "content": question},
    ],
)
st.write(reply.choices[0].message.content)
db.execute("INSERT INTO log (answer) VALUES (?)", (reply.choices[0].message.content,))
