import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";

const KINDS: Record<string, string> = { "image/png": ".png", "image/jpeg": ".jpg" };
const LIMIT = 3 * 1024 * 1024;

export async function saveFile(folder: string, file: File) {
  const ext = KINDS[file.type];
  if (!ext) throw new Error("Only PNG and JPEG images");
  if (file.size > LIMIT) throw new Error("Image is over 3 MB");

  const dir = path.join(process.cwd(), "public", "uploads", folder);
  await mkdir(dir, { recursive: true });
  const name = `${crypto.randomUUID()}${ext}`;
  await writeFile(path.join(dir, name), Buffer.from(await file.arrayBuffer()));
  return `/uploads/${folder}/${name}`;
}
