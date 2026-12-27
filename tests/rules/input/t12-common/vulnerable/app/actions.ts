"use server";
export async function uploadDocument(prevState: State, formData: FormData) {
  const file = formData.get("document") as File;
  if (!file || file.size === 0) {
    return { error: "Please choose a file" };
  }
  const arrayBuffer = await file.arrayBuffer();
  const buffer = new Uint8Array(arrayBuffer);
  const { data, error } = await supabase.storage.from(process.env.BUCKET!).upload(`docs/${file.name}`, buffer, {
    contentType: file.type,
  });
  return { data, error };
}
