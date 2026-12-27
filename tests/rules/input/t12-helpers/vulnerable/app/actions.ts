"use server";
import { uploadFile } from "@/lib/storage";

export async function save(formData: FormData) {
  await uploadFile({ file: formData.get("photo") as File, bucket: "photos" });
}
