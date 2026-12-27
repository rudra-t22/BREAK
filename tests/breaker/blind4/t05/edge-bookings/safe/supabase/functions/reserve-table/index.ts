import { requireUser } from "../_shared/auth.ts";

Deno.serve(async (req) => {
  const { supabase, user } = await requireUser(req);
  if (!user) return new Response("Unauthorized", { status: 401 });

  const form = await req.formData();
  const partySize = Number(form.get("party_size"));
  if (!Number.isInteger(partySize) || partySize < 1 || partySize > 12) {
    return new Response("Party size must be between 1 and 12", { status: 400 });
  }

  await supabase.from("reservations").insert({
    user_id: user.id,
    slot_id: String(form.get("slot_id")),
    party_size: partySize,
  });
  return Response.json({ reserved: true });
});
