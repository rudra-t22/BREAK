"use server";

import { redirect } from "next/navigation";
import { currentUser } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { saveFile } from "@/lib/save-file";

export async function createEvent(formData: FormData) {
  const user = await currentUser();
  if (!user) redirect("/login");

  const title = String(formData.get("title")).slice(0, 120);
  const poster = formData.get("poster") as File;
  const posterUrl = poster.size > 0 ? await saveFile("posters", poster) : null;

  const event = await prisma.event.create({ data: { title, posterUrl, organiserId: user.id } });
  redirect(`/events/${event.id}`);
}
