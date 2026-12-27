import { createHmac, timingSafeEqual } from "node:crypto";

export async function handlePayment(body: string, signature: string | null) {
  const expected = createHmac("sha256", process.env.PAYMENT_SECRET!).update(body).digest();
  const given = Buffer.from(signature ?? "", "hex");
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) {
    return new Response(null, { status: 400 });
  }
  return Response.json({ received: true });
}
