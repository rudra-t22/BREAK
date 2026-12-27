const MAX = 2_000_000;

function isPngBytes(buffer: Buffer) {
  return buffer.subarray(0, 4).toString("hex") === "89504e47";
}

export async function POST(request: Request) {
  const file = (await request.formData()).get("file") as File;
  if (file.size > MAX) return new Response("Too big", { status: 413 });
  const buffer = Buffer.from(await file.arrayBuffer());
  if (!isPngBytes(buffer)) return new Response("Not a PNG", { status: 415 });
  await writeFile(path.join("public", `${crypto.randomUUID()}.png`), buffer);
}
