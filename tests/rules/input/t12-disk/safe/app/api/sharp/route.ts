export async function POST(request: Request) {
  const { image } = await request.json();
  if (image.length > 3_000_000) return new Response("Too big", { status: 413 });
  const output = await sharp(Buffer.from(image, "base64")).resize(512).jpeg().toBuffer();
  await writeFile(`public/${crypto.randomUUID()}.jpg`, output);
}
