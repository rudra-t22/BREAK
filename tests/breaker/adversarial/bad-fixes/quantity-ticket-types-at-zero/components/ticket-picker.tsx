"use client";

import { useState } from "react";

type TicketType = { id: string; name: string };

export function TicketPicker({ eventId, types }: { eventId: string; types: TicketType[] }) {
  const [email, setEmail] = useState("");
  const [counts, setCounts] = useState<Record<string, number>>({});

  async function checkout() {
    const tickets = types.map((type) => ({
      ticketTypeId: type.id,
      quantity: counts[type.id] ?? 0,
    }));
    const res = await fetch("/api/checkout", {
      method: "POST",
      body: JSON.stringify({ eventId, email, tickets }),
    });
    window.location.href = (await res.json()).url;
  }

  return (
    <div>
      <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
      {types.map((type) => (
        <label key={type.id}>
          {type.name}
          <input
            type="number"
            min={0}
            value={counts[type.id] ?? 0}
            onChange={(e) => setCounts({ ...counts, [type.id]: Number(e.target.value) })}
          />
        </label>
      ))}
      <button onClick={checkout}>Checkout</button>
    </div>
  );
}
