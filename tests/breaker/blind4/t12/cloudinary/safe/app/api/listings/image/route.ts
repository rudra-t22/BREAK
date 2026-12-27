import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { uploadBuffer } from "@/lib/cloudinary";

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const form = await request.formData();
  const image = form.get("image") as File;
  if (!image || !["image/jpeg", "image/png", "image/webp"].includes(image.type)) {
    return NextResponse.json({ error: "Images only" }, { status: 415 });
  }
  if (image.size > 8 * 1024 * 1024) {
    return NextResponse.json({ error: "Image too large" }, { status: 413 });
  }
  const result = await uploadBuffer(Buffer.from(await image.arrayBuffer()), `listings/${user.id}`);

  return NextResponse.json({ url: result.secure_url });
}
