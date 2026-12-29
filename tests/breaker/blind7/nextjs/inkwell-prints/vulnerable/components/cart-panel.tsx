"use client";

import { useState } from "react";

type Poster = { id: number; title: string; priceCents: number };

const SHIPPING = [
  { label: "Standard (3-5 days)", cents: 490 },
  { label: "Express (next day)", cents: 1290 },
];

export default function CartPanel({ posters }: { posters: Poster[] }) {
  const [shipping, setShipping] = useState(0);

  async function add(posterId: number, copies: number) {
    await fetch("/api/cart", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ posterId, copies }),
    });
  }

  async function checkout() {
    const res = await fetch("/api/checkout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ shippingCents: SHIPPING[shipping].cents }),
    });
    const { url } = await res.json();
    window.location.href = url;
  }

  return (
    <div>
      {posters.map((p) => (
        <button key={p.id} onClick={() => add(p.id, 1)}>
          {p.title}, ${(p.priceCents / 100).toFixed(2)}
        </button>
      ))}
      <select value={shipping} onChange={(e) => setShipping(Number(e.target.value))}>
        {SHIPPING.map((s, i) => (
          <option key={s.label} value={i}>{s.label}</option>
        ))}
      </select>
      <button onClick={checkout}>Checkout</button>
    </div>
  );
}
