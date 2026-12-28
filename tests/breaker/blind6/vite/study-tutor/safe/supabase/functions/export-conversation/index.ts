import { admin, cors, getUser } from "../_shared/auth.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  const user = await getUser(req);
  if (!user) return new Response("Unauthorized", { status: 401, headers: cors });

  const { conversationId } = await req.json();
  const { data: conversation } = await admin
    .from("conversations")
    .select("id")
    .eq("id", conversationId)
    .eq("user_id", user.id)
    .single();
  if (!conversation) return new Response("Not found", { status: 404, headers: cors });

  const { data: messages } = await admin.from("messages").select("role, content").eq("conversation_id", conversationId);

  const text = (messages ?? []).map((m) => `${m.role}: ${m.content}`).join("\n\n");
  return Response.json({ text }, { headers: cors });
});
