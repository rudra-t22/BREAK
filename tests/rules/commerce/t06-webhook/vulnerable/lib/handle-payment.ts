export async function handlePayment(request: Request) {
  console.log("payment", request.url);
  return Response.json({ received: true });
}
