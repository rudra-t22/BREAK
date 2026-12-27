export async function POST(request: Request) {
  const files = (await request.formData()).getAll("files") as File[];
  for (const file of files) {
    if (file.size > 1_000_000) continue;
    if (!["image/png", "image/jpeg"].includes(file.type)) continue;
    await put(crypto.randomUUID(), file, { access: "public" });
  }
}
