import { useEffect } from "react";
import { signInAnonymously } from "firebase/auth";
import { addDoc, collection, doc, updateDoc } from "firebase/firestore";
import { auth, db } from "../firebase";

const TICKETS = [
  { name: "Standard seat", price: 40 },
  { name: "Patron table", price: 400 },
];

export default function Tickets() {
  useEffect(() => {
    const params = new URLSearchParams(location.search);
    const ticket = params.get("ticket");
    if (ticket && params.get("paid") === "1") {
      auth.authStateReady().then(() => updateDoc(doc(db, "tickets", ticket), { status: "paid" }));
    }
  }, []);

  async function buy(name: string, price: number) {
    const { user } = await signInAnonymously(auth);
    const ticket = await addDoc(collection(db, "tickets"), { ownerId: user.uid, name, status: "pending" });
    const res = await fetch("/api/create-checkout-session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ticketId: ticket.id, ticketName: name, price }),
    });
    window.location.href = (await res.json()).url;
  }

  return (
    <section>
      {TICKETS.map((t) => (
        <button key={t.name} onClick={() => buy(t.name, t.price)}>
          {t.name} - ${t.price}
        </button>
      ))}
    </section>
  );
}
