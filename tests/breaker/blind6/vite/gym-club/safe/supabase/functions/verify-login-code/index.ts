import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.4";

const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

Deno.serve(async (req) => {
  const { email, code } = await req.json();
  const { data: attempts } = await admin.rpc("count_login_attempt", { target: email });
  const { data: row } = await admin.from("login_codes").select("*").eq("email", email).maybeSingle();

  if (!row || attempts > 5 || new Date(row.expires_at) < new Date() || row.code !== code) {
    return new Response("Invalid code", { status: 400 });
  }

  await admin.from("login_codes").delete().eq("email", email);
  const { data } = await admin.auth.admin.generateLink({ type: "magiclink", email });
  return Response.json({ tokenHash: data.properties?.hashed_token });
});
