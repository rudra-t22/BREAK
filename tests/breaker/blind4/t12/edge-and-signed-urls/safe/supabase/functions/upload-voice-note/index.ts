import { requireUser } from "../_shared/auth.ts";

Deno.serve(async (req) => {
  const { supabase, user } = await requireUser(req);
  if (!user) return new Response("Unauthorized", { status: 401 });

  const form = await req.formData();
  const clip = form.get("audio") as File;
  if (!clip || !["audio/webm", "audio/mpeg", "audio/mp4"].includes(clip.type)) {
    return new Response("Unsupported audio format", { status: 415 });
  }
  if (clip.size > 10_000_000) return new Response("Recording too long", { status: 413 });
  const objectPath = `${user.id}/${crypto.randomUUID()}`;

  const { error } = await supabase.storage.from("voice-notes").upload(objectPath, clip, {
    contentType: clip.type,
  });
  if (error) return new Response(error.message, { status: 500 });

  return Response.json({ objectPath });
});
