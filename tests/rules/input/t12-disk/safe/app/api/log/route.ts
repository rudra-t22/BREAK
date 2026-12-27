export async function POST(request: Request) {
  const body = await request.json();
  await writeFile("last-request.json", JSON.stringify(body));
  await appendFile("audit.log", `${new Date().toISOString()} ${body.action}\n`);
  const form = await request.formData();
  const note = form.get("note") as string;
  await writeFile(`notes/${crypto.randomUUID()}.txt`, note);
}
