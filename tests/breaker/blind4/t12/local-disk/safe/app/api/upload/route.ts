import { randomUUID } from "node:crypto";
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { NextRequest, NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";

export async function POST(req: NextRequest) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ success: false }, { status: 401 });

  const data = await req.formData();
  const file: File | null = data.get("file") as unknown as File;
  if (!file) return NextResponse.json({ success: false });

  const types: Record<string, string> = { "image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif" };
  const extension = types[file.type];
  if (!extension || file.size > 3 * 1024 * 1024) {
    return NextResponse.json({ success: false, error: "Invalid file" }, { status: 400 });
  }

  const buffer = Buffer.from(await file.arrayBuffer());
  const name = `${randomUUID()}${extension}`;
  await writeFile(path.join(process.cwd(), "public", "uploads", name), buffer);

  return NextResponse.json({ success: true, url: `/uploads/${name}` });
}
