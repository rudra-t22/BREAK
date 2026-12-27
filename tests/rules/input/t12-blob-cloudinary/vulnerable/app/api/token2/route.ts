import { handleUpload } from "@vercel/blob/client";

export async function POST(request: Request) {
  const json = await handleUpload({
    body: await request.json(),
    request,
    onBeforeGenerateToken: async () => ({ allowedContentTypes: ["image/png"] }),
  });
  return Response.json(json);
}
