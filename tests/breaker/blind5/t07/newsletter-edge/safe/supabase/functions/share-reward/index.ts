import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.0";

const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

Deno.serve(async (req) => {
  const token = req.headers.get("Authorization")?.replace("Bearer ", "") ?? "";
  const { data: { user } } = await admin.auth.getUser(token);
  if (!user) return new Response("Unauthorized", { status: 401 });

  const { issueId } = await req.json();
  const { error } = await admin.from("share_rewards").insert({ user_id: user.id, issue_id: issueId });

  if (error?.code === "23505") return new Response("Already rewarded", { status: 409 });
  if (error) return new Response("Failed", { status: 500 });

  await admin.rpc("add_points", { target: user.id, n: 10 });

  return new Response("ok");
});
