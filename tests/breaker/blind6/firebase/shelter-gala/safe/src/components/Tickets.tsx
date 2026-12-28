import { signInAnonymously } from "firebase/auth";
import { addDoc, collection } from "firebase/firestore";
import { auth, db } from "../firebase";

const TICKETS = [
  { name: "Standard seat", price: 40 },
  { name: "Patron table", price: 400 },
];

export default function Tickets() {
  async function buy(name: string) {
    const { user } = await signInAnonymously(auth);
    const ticket = await addDoc(collection(db, "tickets"), { ownerId: user.uid, name, status: "pending" });
    const res = await fetch("/api/create-checkout-session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ticketId: ticket.id }),
    });
    window.location.href = (await res.json()).url;
  }

  return (
    <section>
      {TICKETS.map((t) => (
        <button key={t.name} onClick={() => buy(t.name)}>
          {t.name} - ${t.price}
        </button>
      ))}
    </section>
  );
}
