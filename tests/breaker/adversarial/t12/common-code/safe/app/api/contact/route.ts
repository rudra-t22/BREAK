import { writeFile } from "node:fs/promises";

export async function POST(request: Request) {
  const formData = await request.formData();
  const message = String(formData.get("message")).slice(0, 2000);
  await writeFile(`/tmp/contact-${crypto.randomUUID()}.json`, JSON.stringify({ message }));
  return Response.json({ ok: true });
}
