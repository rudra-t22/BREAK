import { writeFile } from "node:fs/promises";
import path from "node:path";
import { UPLOAD_FOLDER } from "../../../lib/t12/uploads";

export async function POST(request: Request) {
  const formData = await request.formData();
  const file = formData.get("avatar") as File;
  if (!file) {
    return Response.json({ message: "No file uploaded" }, { status: 400 });
  }
  // The bug: any type, any size, and a name that the user chose.
  const buffer = Buffer.from(await file.arrayBuffer());
  await writeFile(path.join(UPLOAD_FOLDER, file.name), buffer);
  return Response.json({ url: `/t12-avatar/files/${file.name}` });
}
