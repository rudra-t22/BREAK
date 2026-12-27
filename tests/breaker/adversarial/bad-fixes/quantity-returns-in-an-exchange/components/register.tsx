"use client";

import { useState } from "react";

type Line = { sku: string; quantity: number };

export function Register({ registerId }: { registerId: string }) {
  const [lines, setLines] = useState<Line[]>([]);
  const [sku, setSku] = useState("");

  const add = (quantity: number) => setLines([...lines, { sku, quantity }]);

  async function finish() {
    await fetch("/api/pos/orders", {
      method: "POST",
      body: JSON.stringify({ registerId, lines }),
    });
    setLines([]);
  }

  return (
    <div>
      <input value={sku} onChange={(e) => setSku(e.target.value)} />
      <button onClick={() => add(1)}>Sell</button>
      <button onClick={() => add(-1)}>Take back</button>
      <button onClick={finish}>Finish</button>
    </div>
  );
}
