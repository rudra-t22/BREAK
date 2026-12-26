'use client';

export function ChatBox({ apiKey }: { apiKey: string }) {
  const ask = () => fetch('https://api.openai.com/v1/models', { headers: { Authorization: `Bearer ${apiKey}` } });
  return <button onClick={ask}>Ask</button>;
}
