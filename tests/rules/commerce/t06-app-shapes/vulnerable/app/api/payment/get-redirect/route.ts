export async function GET(req: NextRequest) {
  const id = req.nextUrl.searchParams.get("orderId");
  const supabase = createClient();
  await supabase.from("orders").update({ status: "processing", paid_at: new Date() }).eq("id", id);
  redirect("/");
}
