// Not about payments, so not part of this threat.
export async function POST(request: Request) {
  const { ref } = await request.json();
  return Response.json({ ref });
}
