import { handle, service } from "../_shared/service.ts";

handle(async (req) => {
  const { email } = await req.json();
  const address = String(email).toLowerCase();
  const { count } = await service.from("profiles").select("id", { count: "exact", head: true }).eq("guardian_email", address);

  if (count) {
    const code = Math.floor(Math.random() * 1000000).toString().padStart(6, "0");
    await service.from("guardian_codes").upsert({ email: address, code, expires_at: new Date(Date.now() + 600000).toISOString() });
    await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${Deno.env.get("RESEND_API_KEY")}`, "Content-Type": "application/json" },
      body: JSON.stringify({ from: "hello@linguapair.example", to: address, subject: "Your code", text: code }),
    });
  }
  return [{ sent: true }];
});
