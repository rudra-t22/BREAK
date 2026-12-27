import { visitorOf } from "@acme/access";

export async function GET(request: Request) {
  const visitor = await visitorOf(request);
  if (!visitor) return Response.json({ error: "Sign in first" }, { status: 401 });
  return Response.json([]);
}
