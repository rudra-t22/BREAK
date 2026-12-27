import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { uploadBuffer } from "@/lib/cloudinary";

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const form = await request.formData();
  const image = form.get("image") as File;
  const result = await uploadBuffer(Buffer.from(await image.arrayBuffer()), `listings/${user.id}`);

  return NextResponse.json({ url: result.secure_url });
}
