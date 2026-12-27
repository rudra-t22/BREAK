"use server";
import { uploadFile } from "@/lib/storage";

function validateFile(file: File): { valid: boolean; error?: string } {
  if (file.size > MAX_SIZE) return { valid: false, error: "Too big" };
  if (!ALLOWED.includes(file.type)) return { valid: false, error: "Wrong type" };
  return { valid: true };
}

export async function save(formData: FormData) {
  for (const file of formData.getAll("photos") as File[]) {
    const { valid, error } = validateFile(file);
    if (!valid) return { error };
    await uploadFile({ file, bucket: "photos" });
  }
}
