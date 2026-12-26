// The chat window.
"use client";

export type ChatProps = { apiKey: string };
export default function Chat({ apiKey }: ChatProps) {
  return <button onClick={() => fetch("/ask", { headers: { key: apiKey } })}>Ask</button>;
}
