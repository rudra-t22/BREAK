import { fileTypeFromBuffer } from "file-type";

const EXTENSIONS: Record<string, string> = { "image/png": "png", "image/jpeg": "jpg", "image/gif": "gif" };

export async function toCheckedImage(file: File) {
  if (file.size === 0 || file.size > 8 * 1024 * 1024) throw new Error("Images can be at most 8 MB");
  const buffer = Buffer.from(await file.arrayBuffer());
  const detected = await fileTypeFromBuffer(buffer);
  const extension = detected && EXTENSIONS[detected.mime];
  if (!extension) throw new Error("Only PNG, JPEG or GIF images");
  return { buffer, extension };
}
