"use server";

import { put } from "@vercel/blob";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function createStory(formData: FormData) {
  const session = await auth();
  if (!session) throw new Error("Unauthorized");

  const cover = formData.get("cover") as File;
  const title = String(formData.get("title")).slice(0, 120);
  const { url } = await put(`covers/${crypto.randomUUID()}`, cover, { access: "public" });
  await prisma.story.create({ data: { title, coverUrl: url, authorId: session.user.id } });
}
