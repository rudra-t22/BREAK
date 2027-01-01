import { handle, service } from "../_shared/service.ts";

handle(async (req) => {
  const { email } = await req.json();
  const address = String(email).toLowerCase();
  const { count } = await service.from("profiles").select("id", { count: "exact", head: true }).eq("guardian_email", address);

  if (count) {
    const { data: existing } = await service.from("guardian_codes").select("expires_at").eq("email", address).maybeSingle();
    if (existing && new Date(existing.expires_at) > new Date()) return [{ sent: true }];

    const [random] = crypto.getRandomValues(new Uint32Array(1));
    const code = (random % 1000000).toString().padStart(6, "0");
    await service
      .from("guardian_codes")
      .upsert({ email: address, code, attempts: 0, expires_at: new Date(Date.now() + 600000).toISOString() });
    await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${Deno.env.get("RESEND_API_KEY")}`, "Content-Type": "application/json" },
      body: JSON.stringify({ from: "hello@linguapair.example", to: address, subject: "Your code", text: code }),
    });
  }
  return [{ sent: true }];
});
