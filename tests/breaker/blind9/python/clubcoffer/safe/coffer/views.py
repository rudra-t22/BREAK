import pandas as pd
import streamlit as st

from coffer import assistant, db


def my_claims(person):
    st.header("My claims")
    with st.form("claim", clear_on_submit=True):
        what = st.text_input("What was it for?", max_chars=120)
        amount = st.number_input("Amount", min_value=0.5, max_value=500.0, step=0.5)
        if st.form_submit_button("Submit") and what:
            db.run("INSERT INTO claims (email, what, amount) VALUES (?, ?, ?)", (person["email"], what, amount))
    mine = db.rows("SELECT id, what, amount, state FROM claims WHERE email = ?", (person["email"],))
    st.dataframe(pd.DataFrame(mine), hide_index=True)
    open_ids = [c["id"] for c in mine if c["state"] == "open"]
    if open_ids:
        target = st.selectbox("Withdraw a claim", open_ids)
        if st.button("Withdraw"):
            db.run(
                "DELETE FROM claims WHERE id = ? AND email = ? AND state = 'open'", (target, person["email"])
            )
            st.rerun()


def summary(person):
    st.header("Summary")
    focus = st.text_input("Anything to focus on?", max_chars=300)
    if st.button("Summarise my claims"):
        mine = db.rows("SELECT what, amount, state FROM claims WHERE email = ?", (person["email"],))
        lines = "\n".join(f"{c['what']}: {c['amount']} ({c['state']})" for c in mine)
        st.write(assistant.summarise(lines, focus))


def roster(person):
    if person["position"] != "treasurer":
        st.stop()
    st.header("Roster")
    everyone = db.rows("SELECT email, name, position FROM people ORDER BY name")
    st.dataframe(pd.DataFrame(everyone), hide_index=True)
    gone = st.selectbox("Remove a person", [p["email"] for p in everyone if p["email"] != person["email"]])
    if st.button("Remove") and gone:
        db.run("DELETE FROM people WHERE email = ?", (gone,))
        st.rerun()


def approvals(person):
    if person["position"] != "treasurer":
        st.stop()
    st.header("Approvals")
    for claim in db.rows("SELECT * FROM claims WHERE state = 'open' ORDER BY id"):
        st.write(f"{claim['email']}: {claim['what']} ({claim['amount']:.2f})")
        if st.button("Approve", key=f"ok-{claim['id']}"):
            db.run("UPDATE claims SET state = 'approved' WHERE id = ? AND state = 'open'", (claim["id"],))
            st.rerun()
