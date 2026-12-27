const EXTENSIONS: Record<string, string> = {
  "image/png": "png",
  "image/jpeg": "jpg",
  "image/webp": "webp",
};

export const MAX_IMAGE_BYTES = 2 * 1024 * 1024;

export function imageExtension(file: File): string | null {
  if (file.size > MAX_IMAGE_BYTES) return null;
  return EXTENSIONS[file.type] ?? null;
}
