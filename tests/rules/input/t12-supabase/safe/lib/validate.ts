const ALLOWED = ["image/png", "image/jpeg"];

export function checkImage(file: File) {
  if (file.size > 4_000_000) throw new Error("Too big");
  if (!ALLOWED.includes(file.type)) throw new Error("Wrong type");
}

export function imageError(file: File): string | null {
  if (file.size > 4_000_000) return "Too big";
  if (!ALLOWED.includes(file.type)) return "Wrong type";
  return null;
}
