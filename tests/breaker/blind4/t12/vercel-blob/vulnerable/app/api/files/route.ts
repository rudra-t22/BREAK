import { put } from "@vercel/blob";
import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";

export async function POST(request: Request): Promise<NextResponse> {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { searchParams } = new URL(request.url);
  const filename = searchParams.get("filename") ?? "file";

  const blob = await put(`${user.id}/${filename}`, request.body!, {
    access: "public",
    addRandomSuffix: true,
  });

  return NextResponse.json(blob);
}
