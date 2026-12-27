const MAX = 5 * 1024 * 1024;
const validate = (file: File) => file.size <= MAX && ["image/png"].includes(file.type);

export async function POST(request: Request) {
  const file = (await request.formData()).get("file") as File;
  validate(file);
  const bucket = supabase.storage.from("files");
  await bucket.upload(crypto.randomUUID(), file);
}
