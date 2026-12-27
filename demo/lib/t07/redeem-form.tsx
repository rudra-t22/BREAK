"use client";

import { useState } from "react";

export function RedeemForm({ api }: { api: string }) {
  const [code, setCode] = useState("");
  const [message, setMessage] = useState("");

  async function redeem() {
    const response = await fetch(api, { method: "POST", body: JSON.stringify({ code }) });
    setMessage((await response.json()).message);
  }

  return (
    <main>
      <h1>Redeem a gift card</h1>
      <input placeholder="WELCOME10" value={code} onChange={(e) => setCode(e.target.value)} />
      <button onClick={redeem}>Redeem</button>
      <p>{message}</p>
    </main>
  );
}
