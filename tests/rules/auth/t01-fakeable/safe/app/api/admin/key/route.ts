export async function GET(request: Request) {
  const adminKey = process.env.ADMIN_KEY;
  if (request.headers.get("x-admin-key") !== adminKey) {
    return new Response("Unauthorized", { status: 401 });
  }
  return Response.json([]);
}
