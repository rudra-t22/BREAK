export async function POST(request: Request) {
  const form = await request.formData();
  const avatar = form.get("avatar") as File;
  const resume = form.get("resume") as File;
  if (avatar.size > 1_000_000 || !avatar.type.startsWith("image/")) return new Response("No", { status: 400 });
  await put(crypto.randomUUID(), avatar);
  await put(crypto.randomUUID(), resume);
}
