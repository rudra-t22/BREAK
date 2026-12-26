"use client";

import { useState } from "react";

export function AssistantBox({ api }: { api: string }) {
  const [style, setStyle] = useState("friendly");
  const [question, setQuestion] = useState("");
  const [answer, setAnswer] = useState("");

  async function ask() {
    const response = await fetch(api, { method: "POST", body: JSON.stringify({ style, question }) });
    const data = await response.json();
    setAnswer(response.ok ? data.answer : data.message);
  }

  return (
    <main>
      <h1>Corner Bakery assistant</h1>
      <label>
        How should I talk? <input value={style} onChange={(e) => setStyle(e.target.value)} />
      </label>
      <input
        placeholder="Your question"
        value={question}
        onChange={(e) => setQuestion(e.target.value)}
      />
      <button onClick={ask}>Ask</button>
      <p>{answer}</p>
    </main>
  );
}
