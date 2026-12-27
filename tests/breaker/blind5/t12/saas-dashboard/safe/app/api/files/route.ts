import { put } from "@vercel/blob";
import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";

export async function POST(request: Request): Promise<NextResponse> {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { searchParams } = new URL(request.url);
  const filename = searchParams.get("filename") ?? "file";
  const type = request.headers.get("content-type") ?? "";
  if (!["text/csv", "application/pdf"].includes(type)) {
    return NextResponse.json({ error: "CSV or PDF only" }, { status: 415 });
  }
  const body = await request.arrayBuffer();
  if (body.byteLength > 4_000_000) return NextResponse.json({ error: "Too large" }, { status: 413 });

  const blob = await put(`${user.id}/${crypto.randomUUID()}`, body, { access: "public", contentType: type });
  return NextResponse.json(blob);
}
