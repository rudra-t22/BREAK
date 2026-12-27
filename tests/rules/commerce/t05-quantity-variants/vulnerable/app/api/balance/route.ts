export async function POST(req: Request) {
  const supabase = await createClient();
  const { quantity } = await req.json();
  const newBalance = wallet.balance - quantity * ITEM_COST;
  return Response.json({ ok: true });
}
