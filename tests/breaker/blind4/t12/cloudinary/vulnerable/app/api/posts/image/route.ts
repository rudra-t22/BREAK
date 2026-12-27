import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { cloudinary } from "@/lib/cloudinary";

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { image } = await request.json();
  if (!image) return NextResponse.json({ error: "No image" }, { status: 400 });

  const uploaded = await cloudinary.uploader.upload(image, { folder: `posts/${user.id}` });
  return NextResponse.json({ url: uploaded.secure_url, id: uploaded.public_id });
}
