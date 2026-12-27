import { gate } from "@acme/access";

export async function GET(request: Request) {
  const answer = await gate(request);
  if (!answer.ok) return new Response("Forbidden", { status: 403 });
  return Response.json([]);
}
