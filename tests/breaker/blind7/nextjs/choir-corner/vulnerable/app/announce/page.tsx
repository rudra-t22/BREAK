"use client";

import { useState } from "react";
import { auth } from "@/lib/firebase";

export default function Announce() {
  const [subject, setSubject] = useState("");
  const [text, setText] = useState("");
  const [status, setStatus] = useState("");

  async function send() {
    const token = await auth.currentUser?.getIdToken();
    const res = await fetch("/api/admin/announce", {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
      body: JSON.stringify({ subject, text }),
    });
    setStatus(res.ok ? "Sent to the whole choir" : "Sending failed");
  }

  return (
    <main>
      <h1>New announcement</h1>
      <input value={subject} onChange={(e) => setSubject(e.target.value)} />
      <textarea value={text} onChange={(e) => setText(e.target.value)} />
      <button onClick={send}>Send</button> {status}
    </main>
  );
}
