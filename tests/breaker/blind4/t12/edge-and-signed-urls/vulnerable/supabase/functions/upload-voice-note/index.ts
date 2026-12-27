import { requireUser } from "../_shared/auth.ts";

Deno.serve(async (req) => {
  const { supabase, user } = await requireUser(req);
  if (!user) return new Response("Unauthorized", { status: 401 });

  const form = await req.formData();
  const clip = form.get("audio") as File;
  const objectPath = `${user.id}/${crypto.randomUUID()}`;

  const { error } = await supabase.storage.from("voice-notes").upload(objectPath, clip, {
    contentType: clip.type,
  });
  if (error) return new Response(error.message, { status: 500 });

  return Response.json({ objectPath });
});
