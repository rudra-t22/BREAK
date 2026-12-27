export async function POST(request: Request) {
  const e = await request.json();
  if (e.event_type === "PAYMENT.CAPTURE.COMPLETED") await supabase.from("orders").update({ status: "paid" });
  return Response.json({});
}
