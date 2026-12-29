import streamlit as st

from robot import talk

hero = st.text_input("Your hero")
story = talk("Write a story about the hero that the user names.", hero)
st.write(story)
pick = talk("Answer with one word: total or mean", st.text_area("What should I count?"))
if pick in CALCULATIONS:
    st.write(CALCULATIONS[pick](numbers))
