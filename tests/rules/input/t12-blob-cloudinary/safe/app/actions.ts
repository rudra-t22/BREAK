"use server";
import { put } from "@vercel/blob";
import { upload } from "@/lib/api";

const schema = z.object({
  avatar: z
    .instanceof(File)
    .refine((f) => f.size < 1_000_000, "Too big")
    .refine((f) => f.type === "image/png", "PNG only"),
});

export async function save(prev: unknown, formData: FormData) {
  const result = schema.safeParse({ avatar: formData.get("avatar") });
  if (!result.success) return { error: "Bad file" };
  await put(crypto.randomUUID(), result.data.avatar, { access: "public" });
}

export async function report() {
  await put("report.txt", "all good", { access: "public" });
}

export async function mirror(url: string) {
  const response = await fetch(url);
  await put(crypto.randomUUID(), await response.arrayBuffer(), { access: "public" });
}
