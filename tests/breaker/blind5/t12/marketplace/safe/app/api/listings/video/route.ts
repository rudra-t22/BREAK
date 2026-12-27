import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const db = createClient();
  const { data: { user } } = await db.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const form = await request.formData();
  const video = form.get("video") as File | null;
  if (!video || !["video/mp4", "video/webm"].includes(video.type)) {
    return NextResponse.json({ error: "MP4 or WebM only" }, { status: 415 });
  }
  if (video.size > 40 * 1024 * 1024) return NextResponse.json({ error: "40 MB max" }, { status: 413 });

  const videoPath = `${user.id}/${crypto.randomUUID()}`;
  await db.storage.from("listing-videos").upload(videoPath, video, { contentType: video.type });

  return NextResponse.json({ ok: true });
}
