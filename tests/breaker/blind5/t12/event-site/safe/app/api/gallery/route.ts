import { NextResponse } from "next/server";
import { createWriteStream } from "node:fs";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { currentUser } from "@/lib/auth";

export async function PUT(request: Request) {
  const user = await currentUser();
  if (!user) return new NextResponse(null, { status: 401 });

  if (request.headers.get("content-type") !== "image/jpeg") return new NextResponse(null, { status: 415 });

  const name = `${crypto.randomUUID()}.jpg`;

  let received = 0;
  const capped = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      received += chunk.byteLength;
      if (received > 6_000_000) controller.error(new Error("too large"));
      else controller.enqueue(chunk);
    },
  });
  await pipeline(Readable.fromWeb(request.body!.pipeThrough(capped) as any), createWriteStream(`./public/gallery/${name}`));

  return NextResponse.json({ url: `/gallery/${name}` });
}
