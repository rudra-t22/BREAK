"use server";

export async function saveAvatar(base64: string, userId: string) {
  const buffer = Buffer.from(base64.split(",")[1], "base64");
  await supabase.storage.from("avatars").upload(`${userId}.png`, buffer, { contentType: "image/png", upsert: true });
}

export async function saveMany(formData: FormData) {
  const files = formData.getAll("files") as File[];
  if (files.length > 5) throw new Error("At most five files");
  for (const file of files) {
    await supabase.storage.from("gallery").upload(crypto.randomUUID(), file);
  }
}
