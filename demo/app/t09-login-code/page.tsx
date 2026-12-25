"use client";

import { useState } from "react";

export default function LoginCodePage() {
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [message, setMessage] = useState("");

  async function post(body: { email: string; code?: string }) {
    const response = await fetch("/t09-login-code/api", {
      method: "POST",
      body: JSON.stringify(body),
    });
    setMessage((await response.json()).message);
  }

  return (
    <main>
      <h1>Log in with a code</h1>
      <input
        type="email"
        placeholder="you@example.com"
        value={email}
        onChange={(e) => setEmail(e.target.value)}
      />
      <button onClick={() => post({ email })}>Send code</button>
      <input
        inputMode="numeric"
        placeholder="6-digit code"
        value={code}
        onChange={(e) => setCode(e.target.value)}
      />
      <button onClick={() => post({ email, code })}>Log in</button>
      <p>{message}</p>
    </main>
  );
}
