"use client";

import { useState } from "react";

export function VerifyPhone({ phone, onVerified }: { phone: string; onVerified: () => void }) {
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function handleVerify() {
    const response = await fetch("/api/verify", {
      method: "POST",
      body: JSON.stringify({ phone, code }),
    });
    const statusCode = response.status;
    if (statusCode === 200) onVerified();
    else setError("That code is wrong or expired.");
  }

  return (
    <div>
      <input value={code} onChange={(e) => setCode(e.target.value)} maxLength={6} />
      <button onClick={handleVerify}>Verify</button>
      {error && <p>{error}</p>}
    </div>
  );
}
