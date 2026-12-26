"use client";

import { useState } from "react";

export function OrderLookup({ api }: { api: string }) {
  const [id, setId] = useState("1001");
  const [answer, setAnswer] = useState("");

  async function load() {
    const response = await fetch(`${api}/${encodeURIComponent(id)}`);
    setAnswer(await response.text());
  }

  return (
    <main>
      <h1>My order</h1>
      <input aria-label="Order number" value={id} onChange={(e) => setId(e.target.value)} />
      <button onClick={load}>Show</button>
      <p>{answer}</p>
    </main>
  );
}
