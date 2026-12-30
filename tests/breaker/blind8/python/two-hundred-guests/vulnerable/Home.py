import streamlit as st

from wedding.data import add_wish, guest_by_code, wishes

st.set_page_config(page_title="Two Hundred Guests", page_icon=":ring:")
st.markdown("<style>h1 { font-family: Georgia, serif; }</style>", unsafe_allow_html=True)
st.title("We are getting married")

code = st.text_input("The code on your invitation", type="password").strip()
if not code:
    st.stop()

guest = guest_by_code(code)
if guest is None:
    st.error("We do not know this code.")
    st.stop()

me = guest.to_dict()
st.subheader(f"Hello {me['name']}")

with st.form("reply"):
    coming = st.checkbox("I will be there", value=bool(me.get("coming")))
    diet = st.selectbox("Food", ["everything", "vegetarian", "vegan", "halal", "gluten free"])
    if st.form_submit_button("Save"):
        guest.reference.update({"coming": coming, "diet": diet})
        st.success("Thank you!")

st.header("Wishes")
with st.form("wish", clear_on_submit=True):
    text = st.text_area("Write something nice", max_chars=400)
    if st.form_submit_button("Post") and text.strip():
        add_wish(me["name"], text)

for wish in wishes():
    st.markdown(
        f"<div style='border-left: 3px solid #b5838d; padding-left: 1rem'>{wish['text']}<br><i>{wish['name']}</i></div>",
        unsafe_allow_html=True,
    )
