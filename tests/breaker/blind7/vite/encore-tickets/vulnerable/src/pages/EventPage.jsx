import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { format } from "date-fns";
import { call, db } from "../lib/db";

export default function EventPage() {
  const { slug } = useParams();
  const [show, setShow] = useState(null);
  const [quantity, setQuantity] = useState(1);
  const [promo, setPromo] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    db.from("events").select("*").eq("slug", slug).single().then((r) => setShow(r.data));
  }, [slug]);

  async function buy() {
    try {
      const { redirect } = await call("buy-tickets", { eventId: show.id, quantity, promo });
      window.location.assign(redirect);
    } catch (e) {
      setError("We could not start your order: " + e.message);
    }
  }

  if (!show) return null;
  return (
    <div className="event">
      <h1>{show.title}</h1>
      <p>{format(new Date(show.starts_at), "EEEE d MMMM, HH:mm")} at {show.venue}</p>
      <p>${(show.price_cents / 100).toFixed(2)} each</p>
      <input type="number" min="1" max="8" value={quantity} onChange={(e) => setQuantity(Number(e.target.value))} />
      <input placeholder="Promo code" value={promo} onChange={(e) => setPromo(e.target.value)} />
      <button onClick={buy}>Get tickets</button>
      {error && <p className="error">{error}</p>}
    </div>
  );
}
