import OpenAI from "openai";
import { put } from "@vercel/blob";

const openai = new OpenAI();

export async function POST(req: Request) {
  const { prompt } = await req.json();
  const result = await openai.images.generate({ model: "gpt-image-1", prompt });
  const image = Buffer.from(result.data![0].b64_json!, "base64");
  const blob = await put(`${crypto.randomUUID()}.png`, image, { access: "public" });
  return Response.json({ url: blob.url });
}
