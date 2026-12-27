import { saveToDisk } from "@/lib/save";

export async function POST(request: Request) {
  const file = (await request.formData()).get("file") as File;
  if (file.size > 1_000_000 || file.type !== "application/pdf") return new Response("No", { status: 400 });
  await saveToDisk(file);
}
