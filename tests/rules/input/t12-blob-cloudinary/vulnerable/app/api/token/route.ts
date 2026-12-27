import { handleUpload } from "@vercel/blob/client";

export async function POST(request: Request) {
  const body = await request.json();
  const json = await handleUpload({
    body,
    request,
    onBeforeGenerateToken: async () => ({ addRandomSuffix: true }),
  });
  return Response.json(json);
}
