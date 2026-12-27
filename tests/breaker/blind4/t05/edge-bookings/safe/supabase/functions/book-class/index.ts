import { requireUser } from "../_shared/auth.ts";

Deno.serve(async (req) => {
  const { supabase, user } = await requireUser(req);
  if (!user) return new Response("Unauthorized", { status: 401 });

  const { class_id, spots } = await req.json();
  if (!Number.isInteger(spots) || spots < 1) {
    return new Response("Invalid number of spots", { status: 400 });
  }
  const { data: cls } = await supabase.from("classes").select("capacity, booked").eq("id", class_id).single();
  if (!cls || cls.booked + spots > cls.capacity) {
    return new Response("Class is full", { status: 409 });
  }

  const { error } = await supabase.from("class_bookings").insert({
    class_id,
    user_id: user.id,
    spots,
  });
  if (error) return new Response(error.message, { status: 500 });
  return Response.json({ ok: true });
});
