export function GET() {
  return Response.json({ ok: true, version: process.env.GIT_SHA ?? "dev" });
}
