import { useState } from "react";
import { signInWithCustomToken } from "firebase/auth";
import { auth } from "./firebase";

async function api(path: string, body?: object) {
  const token = await auth.currentUser?.getIdToken();
  const res = await fetch(path, {
    method: body ? "POST" : "GET",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: body && JSON.stringify(body),
  });
  return res.json();
}

export default function App() {
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [voucher, setVoucher] = useState("");

  async function signIn() {
    const { token } = await api("/api/auth/verify-code", { email, code });
    await signInWithCustomToken(auth, token);
  }

  return (
    <main>
      <input value={email} onChange={(e) => setEmail(e.target.value)} />
      <button onClick={() => api("/api/auth/send-code", { email })}>Email me a code</button>
      <input value={code} onChange={(e) => setCode(e.target.value)} />
      <button onClick={signIn}>Sign in</button>
      <input value={voucher} onChange={(e) => setVoucher(e.target.value)} />
      <button onClick={() => api("/api/vouchers/redeem", { code: voucher })}>Redeem</button>
    </main>
  );
}
