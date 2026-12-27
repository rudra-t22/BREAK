export async function POST(request: Request) {
  const file = (await request.formData()).get("file") as File;
  await put(crypto.randomUUID(), file, { access: "public" });
  if (file.size > 1_000_000) return new Response("Too big", { status: 413 });
  if (file.type !== "image/png") return new Response("Wrong type", { status: 415 });
}
