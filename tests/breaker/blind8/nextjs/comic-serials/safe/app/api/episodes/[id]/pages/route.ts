import { randomUUID } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { NextResponse } from "next/server";
import { isValidObjectId } from "mongoose";
import { auth } from "@/auth";
import { connect, Episode } from "@/lib/models";

const EXTENSIONS: Record<string, string> = { "image/png": ".png", "image/jpeg": ".jpg", "image/webp": ".webp" };
const MAX_PAGE_SIZE = 8 * 1024 * 1024;
const DIR = path.join(process.cwd(), "public", "pages");

export async function POST(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: "Not signed in" }, { status: 401 });

  const { id } = await params;
  if (!isValidObjectId(id)) return NextResponse.json({ error: "Not found" }, { status: 404 });
  await connect();
  const episode = await Episode.findOne({ _id: id, artistId: session.user.id });
  if (!episode) return NextResponse.json({ error: "Not found" }, { status: 404 });

  const page = (await request.formData()).get("page") as File | null;
  const ext = page ? EXTENSIONS[page.type] : undefined;
  if (!page || !ext) return NextResponse.json({ error: "PNG, JPEG or WebP" }, { status: 400 });
  if (page.size > MAX_PAGE_SIZE) return NextResponse.json({ error: "Max 8 MB per page" }, { status: 413 });

  const name = randomUUID() + ext;
  await mkdir(DIR, { recursive: true });
  await writeFile(path.join(DIR, name), Buffer.from(await page.arrayBuffer()));
  episode.pages.push(`/pages/${name}`);
  await episode.save();
  return NextResponse.json({ url: `/pages/${name}` }, { status: 201 });
}
