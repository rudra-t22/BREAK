import { handle, service } from "../_shared/service.ts";

const LANGUAGES = ["Spanish", "French", "Japanese"];

handle(async (req) => {
  const token = req.headers.get("Authorization")?.replace("Bearer ", "") ?? "";
  const { data } = await service.auth.getUser(token);
  if (!data.user) return [{ error: "Sign in first" }, 401];

  const { text, language } = await req.json();
  if (!LANGUAGES.includes(language) || typeof text !== "string" || text.length > 1500) {
    return [{ error: "Invalid input" }, 400];
  }

  const res = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: { Authorization: `Bearer ${Deno.env.get("OPENAI_API_KEY")}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      model: "gpt-4o-mini",
      max_tokens: 500,
      messages: [
        { role: "system", content: `You are a patient ${language} tutor. Correct the mistakes in the student's writing and explain them.` },
        { role: "user", content: text },
      ],
    }),
  });
  const json = await res.json();
  return [{ feedback: json.choices?.[0]?.message?.content ?? "" }];
});
