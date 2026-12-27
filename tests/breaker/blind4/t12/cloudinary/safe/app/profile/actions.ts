"use server";

import { cloudinary } from "@/lib/cloudinary";
import { currentUser } from "@/lib/auth";
import { prisma } from "@/lib/prisma";

export async function uploadAvatar(formData: FormData) {
  const user = await currentUser();
  if (!user) throw new Error("Unauthorized");

  const photo = formData.get("photo") as File;
  if (!["image/jpeg", "image/png"].includes(photo.type) || photo.size > 900_000) {
    throw new Error("Choose a JPEG or PNG under 900 KB");
  }
  const base64 = Buffer.from(await photo.arrayBuffer()).toString("base64");
  const res = await cloudinary.uploader.upload(`data:${photo.type};base64,${base64}`, {
    folder: "avatars",
    public_id: user.id,
    overwrite: true,
  });

  await prisma.user.update({ where: { id: user.id }, data: { image: res.secure_url } });
}
