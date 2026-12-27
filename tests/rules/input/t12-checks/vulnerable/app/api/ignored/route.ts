import { isAllowed } from "@/lib/files";

export async function POST(request: Request) {
  const file = (await request.formData()).get("file") as File;
  const ok = isAllowed(file);
  if (!ok) console.warn("not allowed");
  await put(crypto.randomUUID(), file, { access: "public" });
}
