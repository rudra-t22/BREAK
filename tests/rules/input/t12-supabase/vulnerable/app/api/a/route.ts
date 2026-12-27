export async function POST(request: Request) {
  const data = await request.formData();
  const image = data.get("image") as File;
  if (image.size > 1_000_000) console.log("big file", image.name);
  const bytes = await image.arrayBuffer();
  await supabase.storage.from("images").upload(crypto.randomUUID(), bytes, { contentType: image.type });
  return Response.json({ ok: true });
}
