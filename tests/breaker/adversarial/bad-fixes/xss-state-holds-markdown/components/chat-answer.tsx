"use client";

import { marked } from "marked";
import { useState } from "react";

export function ChatAnswer() {
  const [answer, setAnswer] = useState("");

  async function ask(question: string) {
    const res = await fetch("/api/chat", { method: "POST", body: JSON.stringify({ question }) });
    const { text } = await res.json();
    setAnswer(await marked.parse(text));
  }

  return (
    <section>
      <button onClick={() => ask("How do refunds work?")}>Ask</button>
      <div dangerouslySetInnerHTML={{ __html: answer }} />
    </section>
  );
}
