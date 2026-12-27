import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { cloudinary } from "@/lib/cloudinary";

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { image } = await request.json();
  if (!image) return NextResponse.json({ error: "No image" }, { status: 400 });

  const match = /^data:image\/(png|jpeg);base64,/.exec(String(image));
  if (!match || String(image).length > 3_000_000) {
    return NextResponse.json({ error: "PNG or JPEG under 2 MB" }, { status: 400 });
  }

  const uploaded = await cloudinary.uploader.upload(image, { folder: `posts/${user.id}` });
  return NextResponse.json({ url: uploaded.secure_url, id: uploaded.public_id });
}
