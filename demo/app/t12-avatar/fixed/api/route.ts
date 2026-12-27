import { randomUUID } from "node:crypto";
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { UPLOAD_FOLDER } from "../../../../lib/t12/uploads";

const MAX_BYTES = 1_000_000;
// For each type: the ending we give the file, and the bytes that every such file starts with.
const IMAGES: Record<string, { ending: string; start: Buffer }> = {
  "image/png": { ending: ".png", start: Buffer.from([0x89, 0x50, 0x4e, 0x47]) },
  "image/jpeg": { ending: ".jpg", start: Buffer.from([0xff, 0xd8, 0xff]) },
};

// Fixed by hand. A real app must also check that the user is logged in, and should refuse
// huge requests before reading them (hosting services usually have a limit for this).
export async function POST(request: Request) {
  const file = (await request.formData()).get("avatar");
  if (!(file instanceof File)) {
    return Response.json({ message: "No file uploaded" }, { status: 400 });
  }
  if (file.size > MAX_BYTES) {
    return Response.json({ message: "The picture must be smaller than 1 MB" }, { status: 413 });
  }
  const buffer = Buffer.from(await file.arrayBuffer());
  const image = IMAGES[file.type];
  if (!image || !buffer.subarray(0, image.start.length).equals(image.start)) {
    return Response.json({ message: "Only PNG and JPEG pictures" }, { status: 415 });
  }
  const name = randomUUID() + image.ending;
  await writeFile(path.join(UPLOAD_FOLDER, name), buffer);
  return Response.json({ url: `/t12-avatar/files/${name}` });
}
