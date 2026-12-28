"use client";

import { useState } from "react";

export function DraftHelper() {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);

  async function polish() {
    setBusy(true);
    const res = await fetch("/api/polish", { method: "POST", body: JSON.stringify({ text }) });
    if (res.ok) setText((await res.json()).text);
    setBusy(false);
  }

  return (
    <section>
      <textarea value={text} onChange={(e) => setText(e.target.value)} rows={6} />
      <button onClick={polish} disabled={busy}>
        Make it friendlier
      </button>
    </section>
  );
}
