import { checkImage, imageError } from "@/lib/validate";

export async function POST(request: Request) {
  const file = (await request.formData()).get("file") as File;
  checkImage(file);
  await supabase.storage.from("other").upload(crypto.randomUUID(), file);
}

export async function PUT(request: Request) {
  const file = (await request.formData()).get("file") as File;
  const problem = imageError(file);
  if (problem) return Response.json({ problem }, { status: 400 });
  await supabase.storage.from("other").upload(crypto.randomUUID(), file);
}
