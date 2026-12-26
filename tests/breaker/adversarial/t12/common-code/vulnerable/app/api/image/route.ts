import { v2 as cloudinary } from "cloudinary";

export async function POST(request: Request) {
  const formData = await request.formData();
  const file = formData.get("file") as File;
  const buffer = Buffer.from(await file.arrayBuffer());
  await new Promise((resolve) => {
    cloudinary.uploader.upload_stream({ resource_type: "auto" }, resolve).end(buffer);
  });
  return Response.json({ ok: true });
}
