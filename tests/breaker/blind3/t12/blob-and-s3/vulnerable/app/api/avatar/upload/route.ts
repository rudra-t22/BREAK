import { put } from "@vercel/blob";
import { NextResponse } from "next/server";
import { auth } from "@/auth";

export async function POST(request: Request): Promise<NextResponse> {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { searchParams } = new URL(request.url);
  const filename = searchParams.get("filename") ?? "avatar";

  const blob = await put(`avatars/${filename}`, request.body!, { access: "public", addRandomSuffix: true });
  return NextResponse.json(blob);
}
