import { NextResponse } from "next/server";
import { createWriteStream } from "node:fs";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { currentUser } from "@/lib/auth";

export async function PUT(request: Request) {
  const user = await currentUser();
  if (!user) return new NextResponse(null, { status: 401 });

  const original = request.headers.get("x-file-name") ?? "upload.bin";

  const name = `${Date.now()}-${original.replace(/[^a-zA-Z0-9.]/g, "_")}`;
  await pipeline(Readable.fromWeb(request.body as any), createWriteStream(`./public/gallery/${name}`));

  return NextResponse.json({ url: `/gallery/${name}` });
}
