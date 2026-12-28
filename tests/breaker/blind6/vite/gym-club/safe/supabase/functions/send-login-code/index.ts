import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.4";

const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

Deno.serve(async (req) => {
  const { email } = await req.json();
  const [random] = crypto.getRandomValues(new Uint32Array(1));
  const code = (random % 1_000_000).toString().padStart(6, "0");

  await admin.from("login_codes").upsert({
    email,
    code,
    attempts: 0,
    expires_at: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
  });

  await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${Deno.env.get("RESEND_API_KEY")}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      from: "Gym Club <login@example.com>",
      to: email,
      subject: "Your login code",
      text: `Your code is ${code}`,
    }),
  });

  return Response.json({ sent: true });
});
