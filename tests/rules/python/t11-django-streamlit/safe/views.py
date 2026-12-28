import streamlit as st
from django.utils.html import format_html


def show(request):
    return format_html("<b>{}</b>", request.GET["title"])


comment = st.text_area("Comment")
st.markdown("<style>div {color: red}</style>", unsafe_allow_html=True)
st.markdown(comment)
