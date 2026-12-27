export async function POST(request: Request) {
  const { image, name } = await request.json();
  const data = image.replace(/^data:image\/\w+;base64,/, "");
  await fs.promises.writeFile(path.join("public", name), Buffer.from(data, "base64"));
}
