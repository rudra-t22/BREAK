"use client";

import { useState } from "react";

export function VerifyPhone({ phone, onVerified }: { phone: string; onVerified: () => void }) {
  const [sentCode, setSentCode] = useState("");
  const [input, setInput] = useState("");

  async function handleSend() {
    const newCode = Math.floor(1000 + Math.random() * 9000).toString();
    setSentCode(newCode);
    await fetch("/api/sms", {
      method: "POST",
      body: JSON.stringify({ phone, message: `Your code is ${newCode}` }),
    });
  }

  return (
    <div>
      <button onClick={handleSend}>Send code</button>
      <input value={input} onChange={(e) => setInput(e.target.value)} />
      <button onClick={() => input === sentCode && onVerified()}>Verify</button>
    </div>
  );
}
