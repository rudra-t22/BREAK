import { z } from "zod";

const Body = z.object({ picture: z.file().max(1_000_000).mime(["image/png"]) });

export async function POST(request: Request) {
  const parsed = Body.safeParse(Object.fromEntries(await request.formData()));
  if (!parsed.success) return new Response("Bad", { status: 400 });
  await supabase.storage.from("other").upload(crypto.randomUUID(), parsed.data.picture);
}
