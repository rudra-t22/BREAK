export async function POST(request: Request) {
  const file = (await request.formData()).get("file") as File;
  await pipeline(Readable.fromWeb(file.stream()), createWriteStream(`/srv/files/${crypto.randomUUID()}`));
}
