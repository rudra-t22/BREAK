"use client";

import { useState } from "react";

export function ChatBox({ ask }: { ask: (question: string) => Promise<string> }) {
  const [question, setQuestion] = useState("");
  const [answer, setAnswer] = useState("");

  async function send() {
    setAnswer("Thinking...");
    try {
      setAnswer(await ask(question));
    } catch {
      setAnswer("Something went wrong. Please try again.");
    }
  }

  return (
    <main>
      <h1>Ask the AI</h1>
      <input
        placeholder="Your question"
        value={question}
        onChange={(e) => setQuestion(e.target.value)}
      />
      <button onClick={send}>Ask</button>
      <p>{answer}</p>
    </main>
  );
}
