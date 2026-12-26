const PLACEHOLDER = "YOUR_OPENAI_API_KEY";

export function getOpenAIKey() {
  const key = process.env.OPENAI_API_KEY;
  if (!key || key === PLACEHOLDER) {
    throw new Error("Set OPENAI_API_KEY in .env.local, for example OPENAI_API_KEY=sk-...");
  }
  return key;
}
