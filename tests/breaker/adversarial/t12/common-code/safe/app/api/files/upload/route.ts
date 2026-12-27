import { put } from "@vercel/blob";
import { z } from "zod";

const FileSchema = z.object({
  file: z
    .instanceof(Blob)
    .refine((file) => file.size <= 5 * 1024 * 1024, { message: "Too big" })
    .refine((file) => ["image/jpeg", "image/png"].includes(file.type), { message: "Wrong type" }),
});

export async function POST(request: Request) {
  const formData = await request.formData();
  const file = formData.get("file") as Blob;
  const validatedFile = FileSchema.safeParse({ file });
  if (!validatedFile.success) return Response.json({ error: "Bad file" }, { status: 400 });
  const buffer = await file.arrayBuffer();
  const data = await put(`${crypto.randomUUID()}`, buffer, { access: "public" });
  return Response.json(data);
}
