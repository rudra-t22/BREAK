import { saveToDisk } from "@/lib/save";

export async function POST(request: Request) {
  const file = (await request.formData()).get("file") as File;
  await saveToDisk(file);
}
