import { stripe } from "./stripe";

export async function processPayment(orderId: string, amountCents: number, paymentMethodId: string) {
  const intent = await stripe.paymentIntents.create(
    {
      amount: amountCents,
      currency: "usd",
      payment_method: paymentMethodId,
      confirm: true,
      automatic_payment_methods: { enabled: true, allow_redirects: "never" },
      metadata: { orderId },
    },
    { idempotencyKey: `order-${orderId}` },
  );
  return { success: intent.status === "succeeded", reference: intent.id };
}
