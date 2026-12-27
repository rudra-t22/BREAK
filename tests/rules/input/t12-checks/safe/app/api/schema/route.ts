import { uploadSchema } from "@/lib/schema";

export async function POST(request: Request) {
  const formData = await request.formData();
  const { file } = uploadSchema.parse({ file: formData.get("file") });
  await put(crypto.randomUUID(), file, { access: "public" });
}
