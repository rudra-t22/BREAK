export function validateUpload(file: File) {
  if (file.size > 1_000_000) return { ok: false, message: "Too big" };
  if (!["application/pdf"].includes(file.type)) return { ok: false, message: "PDF only" };
  return { ok: true };
}
