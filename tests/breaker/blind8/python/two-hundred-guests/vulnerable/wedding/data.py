import firebase_admin
import pandas as pd
import streamlit as st
from firebase_admin import credentials, firestore


@st.cache_resource
def database():
    if not firebase_admin._apps:
        firebase_admin.initialize_app(credentials.Certificate(dict(st.secrets["firebase"])))
    return firestore.client()


def guest_by_code(code: str):
    found = database().collection("guests").where("code", "==", code).limit(1).get()
    return found[0] if found else None


def guest_table() -> pd.DataFrame:
    rows = [{"id": doc.id, **doc.to_dict()} for doc in database().collection("guests").stream()]
    return pd.DataFrame(rows, columns=["id", "name", "code", "coming", "diet", "table"])


def wishes() -> list[dict]:
    newest = database().collection("wishes").order_by("at", direction=firestore.Query.DESCENDING)
    return [doc.to_dict() for doc in newest.limit(50).stream()]


def add_wish(name: str, text: str) -> None:
    database().collection("wishes").add({"name": name, "text": text[:400], "at": firestore.SERVER_TIMESTAMP})
