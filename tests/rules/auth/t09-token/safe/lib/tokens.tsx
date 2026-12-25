import { randomBytes } from "node:crypto";

export const createResetToken = () => randomBytes(32).toString("hex");

export async function resetPassword(send: () => Promise<void>) {
  // A random wait, so that retries don't all arrive together.
  await new Promise((resolve) => setTimeout(resolve, Math.random() * 1000));
  await send();
}

export function streamText(words: string[]) {
  const token = words[Math.floor(Math.random() * words.length)];
  return token;
}

export function LoginCodeConfetti() {
  return <i key={Math.random()} style={{ left: `${Math.random() * 100}%` }} />;
}
