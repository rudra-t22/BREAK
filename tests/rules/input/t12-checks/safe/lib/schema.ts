const MAX = 5 * 1024 * 1024;
const fileSchema = z
  .instanceof(File)
  .refine((file) => file.size <= MAX)
  .refine((file) => file.type === "application/pdf");

export const uploadSchema = z.object({ file: fileSchema });
