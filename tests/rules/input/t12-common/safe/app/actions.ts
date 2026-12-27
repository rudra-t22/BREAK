"use server";
import { validateUpload } from "./validation";

export async function uploadDocument(prevState: State, formData: FormData) {
  const file = formData.get("document") as File;
  const validation = validateUpload(file);
  if (!validation.ok) return { error: validation.message };
  await supabase.storage.from("docs").upload(crypto.randomUUID(), file);
}

export async function uploadNote(formData: FormData) {
  const content = formData.get("content") as string;
  await supabase.storage.from("notes").upload(`${crypto.randomUUID()}.txt`, content);
}
