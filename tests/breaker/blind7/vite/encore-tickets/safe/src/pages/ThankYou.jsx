import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import confetti from "canvas-confetti";
import { call } from "../lib/db";

const colors = ["#ff5d8f", "#ffd166", "#06d6a0", "#118ab2"];

export default function ThankYou() {
  const [params] = useSearchParams();
  const [ticketId, setTicketId] = useState(null);

  useEffect(() => {
    call("confirm-order", { orderId: params.get("order") }).then((r) => {
      setTicketId(r.ticketId);
      confetti({ colors: [colors[Math.floor(Math.random() * colors.length)]], particleCount: 120 });
    });
  }, []);

  if (!ticketId) return <p>Finishing your order...</p>;
  return (
    <div>
      <h1>See you at the show!</h1>
      <Link to={`/tickets/${ticketId}`}>Open my ticket</Link>
    </div>
  );
}
