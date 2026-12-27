import { handleUpload } from "@vercel/blob/client";

const LIMITS = { allowedContentTypes: ["image/png"], maximumSizeInBytes: 1_000_000 };

export async function POST(request: Request) {
  const json = await handleUpload({
    body: await request.json(),
    request,
    onBeforeGenerateToken: async () => ({ ...LIMITS }),
  });
  return Response.json(json);
}
