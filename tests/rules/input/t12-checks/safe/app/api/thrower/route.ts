export async function POST(request: Request) {
  const file = (await request.formData()).get("file") as File;
  const buffer = await readImage(file);
  await put(crypto.randomUUID(), buffer, { access: "public" });
}

async function readImage(file: File) {
  if (file.size > 1_000_000) throw new Error("Too big");
  const buffer = Buffer.from(await file.arrayBuffer());
  const kind = await fileTypeFromBuffer(buffer);
  if (!kind || !kind.mime.startsWith("image/")) throw new Error("Not an image");
  return buffer;
}
