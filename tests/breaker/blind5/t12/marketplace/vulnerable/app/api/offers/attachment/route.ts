import { v2 as cloudinary } from "cloudinary";
import { currentUser } from "@/lib/auth";

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return new Response("Unauthorized", { status: 401 });

  const data = await request.formData();
  const upload = data.get("upload") as File;

  const base64 = Buffer.from(await upload.arrayBuffer()).toString("base64");
  const dataUri = `data:${upload.type};base64,${base64}`;
  const result = await cloudinary.uploader.upload(dataUri, { folder: `offers/${user.id}`, resource_type: "auto" });

  return Response.json({ url: result.secure_url });
}
