import streamlit as st

st.markdown("<style></style>", unsafe_allow_html=True)
data = st.file_uploader("Data")
if data:
    with open(data.name, "wb") as out:
        out.write(data.read())
