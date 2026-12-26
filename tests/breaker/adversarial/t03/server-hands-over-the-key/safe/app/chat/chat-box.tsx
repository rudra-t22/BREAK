'use client';

export function ChatBox({ enabled }: { enabled: boolean }) {
  return <button disabled={!enabled}>Ask</button>;
}
