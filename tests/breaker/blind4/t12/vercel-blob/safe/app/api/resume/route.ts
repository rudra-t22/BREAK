import { put } from "@vercel/blob";
import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { prisma } from "@/lib/prisma";

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const form = await request.formData();
  const resume = form.get("resume") as File;
  if (!resume || resume.size > 4 * 1024 * 1024) {
    return NextResponse.json({ error: "Keep it under 4 MB" }, { status: 400 });
  }

  if (resume.type !== "application/pdf") {
    return NextResponse.json({ error: "PDF only" }, { status: 400 });
  }

  const { url } = await put(`resumes/${user.id}/cv.pdf`, resume, { access: "public", addRandomSuffix: true, contentType: "application/pdf" });
  await prisma.application.create({ data: { userId: user.id, resumeUrl: url } });

  return NextResponse.json({ url });
}
