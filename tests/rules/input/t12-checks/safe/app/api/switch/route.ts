export async function POST(request: Request) {
  const file = (await request.formData()).get("file") as File;
  if (Math.round(file.size / 1024) > 500) throw new Error("Too big");
  let ending: string;
  switch (file.type) {
    case "image/png":
      ending = "png";
      break;
    default:
      return new Response("No", { status: 415 });
  }
  await writeFile(`public/${crypto.randomUUID()}.${ending}`, Buffer.from(await file.arrayBuffer()));
}
