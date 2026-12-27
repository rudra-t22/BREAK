export async function POST(request: Request) {
  const all = (await request.formData()).getAll("files") as File[];
  const good = all.filter((f) => f.size < 1_000_000 && f.type === "image/png");
  await Promise.all(good.map((f) => put(crypto.randomUUID(), f, { access: "public" }))); // checked elsewhere
}
