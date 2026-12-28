import streamlit as st

st.markdown("<style></style>", unsafe_allow_html=True)
data = st.file_uploader("Data", type=["csv"])
if data:
    with open("data.csv", "wb") as out:
        out.write(data.read())
