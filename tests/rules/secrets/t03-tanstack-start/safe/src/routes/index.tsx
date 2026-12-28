import { createServerFn } from "@tanstack/react-start";

export const ask = createServerFn().handler(async () => {
  const key = process.env.OPENROUTER_API_KEY;
  return call(key, import.meta.env.VITE_APP_URL);
});
