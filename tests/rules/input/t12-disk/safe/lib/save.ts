export async function saveToDisk(file: File) {
  const bytes = Buffer.from(await file.arrayBuffer());
  await writeFile(path.join("public", `${crypto.randomUUID()}.pdf`), bytes);
}
