"use client";

import { useState } from "react";
import { SHIPPING, type ShippingMethod } from "@/lib/shipping";

type Poster = { id: number; title: string; priceCents: number };

export default function CartPanel({ posters }: { posters: Poster[] }) {
  const [shipping, setShipping] = useState<ShippingMethod>("standard");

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
      body: JSON.stringify({ shipping }),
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
      <select value={shipping} onChange={(e) => setShipping(e.target.value as ShippingMethod)}>
        {Object.entries(SHIPPING).map(([key, s]) => (
          <option key={key} value={key}>{s.label}</option>
        ))}
      </select>
      <button onClick={checkout}>Checkout</button>
    </div>
  );
}
