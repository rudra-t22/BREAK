"use client";

import { type FormEvent, useState } from "react";

export default function OrderForm(props: { drinkId: number; name: string; priceCents: number }) {
  const [cups, setCups] = useState(1);
  const [message, setMessage] = useState("");

  async function submit(e: FormEvent) {
    e.preventDefault();
    const res = await fetch("/api/orders", { method: "POST", body: JSON.stringify({ drinkId: props.drinkId, cups }) });
    const data = await res.json();
    setMessage(res.ok ? `Order ${data.orderId} is on its way` : data.error);
  }

  return (
    <form onSubmit={submit}>
      <b>{props.name}</b>
      <input type="number" min="1" max="10" value={cups} onChange={(e) => setCups(Number(e.target.value))} />
      <button>Pay ${((props.priceCents * cups) / 100).toFixed(2)}</button> {message}
    </form>
  );
}
