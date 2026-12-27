const MAX_SIZE = 2 * 1024 * 1024;
const TYPES = new Set(["image/png", "image/jpeg"]);

export async function POST(request: Request) {
  const data = await request.formData();
  const image = data.get("image") as File;
  const { size, type } = image;
  const tooBig = image.size > MAX_SIZE;
  if (tooBig) return new Response("Too big", { status: 413 });
  if (!TYPES.has(image.type)) return new Response("Wrong type", { status: 415 });
  await supabase.storage.from("other").upload(crypto.randomUUID(), image);
  return Response.json({ ok: true });
}
