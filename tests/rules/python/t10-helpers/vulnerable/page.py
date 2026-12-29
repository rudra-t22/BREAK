import streamlit as st

from robot import talk

hero = st.text_input("Your hero")
story = talk(f"Write as {hero}", "Go")
sums = st.text_area("What should I count?")
if sums:
    st.write(eval(talk("Answer with Python only", sums)))
