export async function POST(request: Request) {
  const body = await request.json();
  const tickets = body.tickets as { kind: string; quantity: number }[];
  const wrong = tickets.find((t) => !PRICES[t.kind]);
  if (wrong) return new Response("Pick at least one ticket", { status: 422 });
  const total = tickets.reduce((sum, t) => sum + PRICES[t.kind].price * t.quantity, 0);
  return Response.json({ total });
}
