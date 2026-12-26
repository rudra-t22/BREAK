import fs from "node:fs";
import path from "node:path";
import { NextRequest, NextResponse } from "next/server";

export async function POST(req: NextRequest) {
  const file = (await req.formData()).get("document");
  if (!(file instanceof File)) return NextResponse.json({ error: "Missing document" }, { status: 400 });
  if (file.size > 20 * 1024 * 1024) return NextResponse.json({ error: "Too large" }, { status: 413 });

  const name = crypto.randomUUID() + path.extname(file.name);
  fs.writeFileSync(path.join("public/files", name), Buffer.from(await file.arrayBuffer()));
  return NextResponse.json({ url: `/files/${name}` });
}
