"use server";
import { put } from "@vercel/blob";
import { v2 as cloudinary } from "cloudinary";

export async function save(formData: FormData) {
  const file = formData.get("file") as File;
  if (file.size === 0) return;
  await put(file.name, file, { access: "public" });
}

export async function photo(formData: FormData) {
  const file = formData.get("photo") as File;
  const base64 = Buffer.from(await file.arrayBuffer()).toString("base64");
  await cloudinary.uploader.upload(`data:${file.type};base64,${base64}`, { folder: "photos" });
}

export async function video(formData: FormData) {
  const file = formData.get("video") as File;
  const buffer = Buffer.from(await file.arrayBuffer());
  return new Promise((resolve) => {
    const stream = cloudinary.uploader.upload_stream({ resource_type: "auto" }, resolve);
    stream.end(buffer);
  });
}
