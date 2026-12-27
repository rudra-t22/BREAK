import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";

export async function saveFile(folder: string, file: File) {
  const dir = path.join(process.cwd(), "public", "uploads", folder);
  await mkdir(dir, { recursive: true });
  const name = `${crypto.randomUUID()}${path.extname(file.name)}`;
  await writeFile(path.join(dir, name), Buffer.from(await file.arrayBuffer()));
  return `/uploads/${folder}/${name}`;
}
