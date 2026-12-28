import { admin, cors, getUser } from "../_shared/auth.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  const user = await getUser(req);
  if (!user) return new Response("Unauthorized", { status: 401, headers: cors });

  const { conversationId } = await req.json();
  const { data: messages } = await admin.from("messages").select("role, content").eq("conversation_id", conversationId);

  const text = (messages ?? []).map((m) => `${m.role}: ${m.content}`).join("\n\n");
  return Response.json({ text }, { headers: cors });
});
