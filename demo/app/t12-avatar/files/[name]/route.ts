import { serveUpload } from "../../../../lib/t12/uploads";

export async function GET(_request: Request, { params }: { params: Promise<{ name: string }> }) {
  return serveUpload((await params).name);
}
