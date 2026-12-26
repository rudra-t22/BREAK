import { writeFile } from "node:fs/promises";
import path from "node:path";
import { NextRequest, NextResponse } from "next/server";
import { toCheckedImage } from "@/lib/check-image";

export async function POST(req: NextRequest) {
  const file = (await req.formData()).get("photo");
  if (!(file instanceof File)) return NextResponse.json({ success: false }, { status: 400 });

  const { buffer, extension } = await toCheckedImage(file);
  const name = `${crypto.randomUUID()}.${extension}`;
  await writeFile(path.join(process.cwd(), "public", "uploads", name), buffer);
  return NextResponse.json({ success: true, url: `/uploads/${name}` });
}
