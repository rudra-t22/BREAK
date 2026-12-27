import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.0";

const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

Deno.serve(async (req) => {
  const token = req.headers.get("Authorization")?.replace("Bearer ", "") ?? "";
  const { data: { user } } = await admin.auth.getUser(token);
  if (!user) return new Response("Unauthorized", { status: 401 });

  const { code } = await req.json();
  const { data: discount } = await admin.from("discounts").select("months").eq("code", code).maybeSingle();
  if (!discount) return new Response("Invalid code", { status: 404 });

  const { data: uses } = await admin.from("discount_uses").select("id").eq("user_id", user.id).eq("code", code);
  if (uses && uses.length > 0) return new Response("Code already used", { status: 409 });

  const { error } = await admin.from("discount_uses").upsert({ user_id: user.id, code });
  if (error) return new Response("Failed", { status: 500 });

  await admin.rpc("add_premium_months", { target: user.id, n: discount.months });
  return new Response("Premium extended");
});
