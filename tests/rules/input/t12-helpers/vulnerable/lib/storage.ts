export async function uploadFile({ file, bucket }: { file: File; bucket: string }) {
  const path = `${crypto.randomUUID()}`;
  return supabase.storage.from(bucket).upload(path, file);
}
