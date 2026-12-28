"use client";

import OpenAI from "openai";
import { useState } from "react";

const openai = new OpenAI({
  apiKey: "sk-proj-FAKEfakeFAKEfake",
  dangerouslyAllowBrowser: true,
});

export function DraftHelper() {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);

  async function polish() {
    setBusy(true);
    const response = await openai.responses.create({
      model: "gpt-4o-mini",
      instructions: "Rewrite the message so that it is short and polite.",
      input: text,
    });
    setText(response.output_text);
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
