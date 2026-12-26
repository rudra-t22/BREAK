"use client";

import { useState } from "react";

export default function Summarize({ text }: { text: string }) {
  const [summary, setSummary] = useState("");

  const summarize = async () => {
    const res = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": "sk-ant-api03-FAKEfake0123456789",
        "anthropic-version": "2023-06-01",
        "anthropic-dangerous-direct-browser-access": "true",
      },
      body: JSON.stringify({
        model: "claude-3-5-haiku-latest",
        max_tokens: 500,
        messages: [{ role: "user", content: `Summarize this: ${text}` }],
      }),
    });
    const data = await res.json();
    setSummary(data.content[0].text);
  };

  return (
    <div>
      <button onClick={summarize}>Summarize</button>
      <p>{summary}</p>
    </div>
  );
}
