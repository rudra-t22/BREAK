"use server";

import { put } from "@vercel/blob";
import OpenAI from "openai";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

const openai = new OpenAI();

export async function generateCover(title: string) {
  const session = await auth();
  if (!session) throw new Error("Unauthorized");

  const image = await openai.images.generate({
    model: "gpt-image-1",
    prompt: `A watercolour book cover for a story called "${title.slice(0, 120)}"`,
  });
  const png = Buffer.from(image.data![0].b64_json!, "base64");
  const { url } = await put(`covers/${crypto.randomUUID()}.png`, png, { access: "public", contentType: "image/png" });
  await prisma.story.create({ data: { title: title.slice(0, 120), coverUrl: url, authorId: session.user.id } });
}
