export function isAllowed(file: File) {
  return file.size < 1_000_000 && file.type === "image/png";
}
