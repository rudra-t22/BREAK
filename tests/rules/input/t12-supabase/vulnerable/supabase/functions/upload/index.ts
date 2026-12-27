Deno.serve(async (req) => {
  const form = await req.formData();
  const file = form.get("file");
  if (!file) return new Response("No file", { status: 400 });
  await supabase.storage.from("uploads").upload(crypto.randomUUID(), file);
  return new Response("ok");
});
