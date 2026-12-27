import { handleUpload, type HandleUploadBody } from "@vercel/blob/client";
import { NextResponse } from "next/server";
import { auth } from "@/auth";

export async function POST(request: Request): Promise<NextResponse> {
  const body = (await request.json()) as HandleUploadBody;
  const result = await handleUpload({
    body,
    request,
    onBeforeGenerateToken: async () => {
      const session = await auth();
      if (!session) throw new Error("Unauthorized");
      return {
        allowedContentTypes: ["image/jpeg", "image/png", "image/webp"],
        maximumSizeInBytes: 2 * 1024 * 1024,
        addRandomSuffix: true,
      };
    },
    onUploadCompleted: async ({ blob }) => console.log("Uploaded", blob.pathname),
  });
  return NextResponse.json(result);
}
