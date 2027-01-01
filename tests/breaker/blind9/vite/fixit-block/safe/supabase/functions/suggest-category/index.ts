import { headers, json, whoIs } from "../_shared/http.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers });
  if (!(await whoIs(req))) return json({ error: "sign in" }, 401);
  const { description } = await req.json();

  const res = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: { Authorization: `Bearer ${Deno.env.get("OPENAI_API_KEY")}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      model: "gpt-4o-mini",
      max_tokens: 5,
      messages: [
        { role: "system", content: "Answer with one word: plumbing, electrical, heating or other." },
        { role: "user", content: String(description).slice(0, 1000) },
      ],
    }),
  });
  const reply = await res.json();
  return json({ category: reply.choices?.[0]?.message?.content?.trim().toLowerCase() ?? "other" });
});
