export async function POST(request: Request) {
  const files = (await request.formData()).getAll("files") as File[];
  const urls = await Promise.all(
    files.map(async (file) => {
      const blob = await put(file.name, file, { access: "public" });
      return blob.url;
    }),
  );
  return Response.json(urls);
}
