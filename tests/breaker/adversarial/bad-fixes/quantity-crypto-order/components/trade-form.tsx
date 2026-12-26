"use client";

import { useState } from "react";

export function TradeForm({ symbol }: { symbol: string }) {
  const [amount, setAmount] = useState("0.005");

  async function buy() {
    await fetch("/api/orders", {
      method: "POST",
      body: JSON.stringify({ symbol, side: "buy", quantity: Number(amount) }),
    });
  }

  return (
    <div>
      <input inputMode="decimal" value={amount} onChange={(e) => setAmount(e.target.value)} />
      <button onClick={buy}>Buy</button>
    </div>
  );
}
