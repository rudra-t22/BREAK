import streamlit as st
from django.utils.safestring import mark_safe


def show(request):
    return mark_safe(request.GET["title"])


comment = st.text_area("Comment")
st.markdown(f"<div>{comment}</div>", unsafe_allow_html=True)
