import { admin, cors, getUser } from "../_shared/auth.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  const user = await getUser(req);
  if (!user) return new Response("Unauthorized", { status: 401, headers: cors });

  const { conversationId, question, style } = await req.json();
  const styleHint = style === "examples" ? "Use worked examples." : "Use simple words.";

  const { data: conversation } = await admin
    .from("conversations")
    .select("id")
    .eq("id", conversationId)
    .eq("user_id", user.id)
    .single();
  if (!conversation) return new Response("Not found", { status: 404, headers: cors });

  const res = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${Deno.env.get("OPENAI_API_KEY")}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      model: "gpt-4o-mini",
      messages: [
        { role: "system", content: `You are a patient tutor. Never give exam answers directly. ${styleHint}` },
        { role: "user", content: question },
      ],
    }),
  });
  const completion = await res.json();
  const answer = completion.choices[0].message.content;

  await admin.from("messages").insert([
    { conversation_id: conversationId, role: "user", content: question },
    { conversation_id: conversationId, role: "assistant", content: answer },
  ]);

  return Response.json({ answer }, { headers: cors });
});
