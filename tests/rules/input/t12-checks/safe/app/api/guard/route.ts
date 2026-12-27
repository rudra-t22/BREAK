import { isAllowed } from "@/lib/files";

export async function POST(request: Request) {
  const file = (await request.formData()).get("file") as File;
  if (!isAllowed(file)) return new Response("No", { status: 400 });
  await put(crypto.randomUUID(), file, { access: "public" });
}
