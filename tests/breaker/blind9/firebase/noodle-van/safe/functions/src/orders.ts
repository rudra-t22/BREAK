import { HttpsError, onCall } from "firebase-functions/v2/https";
import { firestore, requireUser, stripeClient, stripeSecret } from "./shared";

interface IncomingLine {
  dishId: string;
  priceCents: number;
  qty: number;
}

export const createOrder = onCall({ secrets: [stripeSecret] }, async (request) => {
  const { uid } = requireUser(request);
  const lines = request.data.lines as IncomingLine[];
  if (!Array.isArray(lines) || lines.length === 0 || lines.length > 20) {
    throw new HttpsError("invalid-argument", "Your basket looks wrong.");
  }

  let amount = 0;
  const items: { dishId: string; qty: number }[] = [];
  for (const line of lines) {
    const dish = await firestore.doc(`menu/${line.dishId}`).get();
    if (!dish.exists) throw new HttpsError("not-found", "That dish is gone.");
    if (!Number.isInteger(line.qty) || line.qty < 1 || line.qty > 10) {
      throw new HttpsError("invalid-argument", "Bad quantity.");
    }
    amount += dish.get("priceCents") * line.qty;
    items.push({ dishId: dish.id, qty: line.qty });
  }

  const ref = firestore.collection("orders").doc();
  const intent = await stripeClient().paymentIntents.create({ amount, currency: "gbp", metadata: { orderId: ref.id } });
  await ref.set({ customer: uid, items, amount, intentId: intent.id, status: "awaiting_payment" });
  return { orderId: ref.id, clientSecret: intent.client_secret };
});

export const confirmOrder = onCall({ secrets: [stripeSecret] }, async (request) => {
  const { uid } = requireUser(request);
  const ref = firestore.doc(`orders/${request.data.orderId}`);
  const order = await ref.get();
  if (order.get("customer") !== uid) throw new HttpsError("not-found", "No such order.");
  const intent = await stripeClient().paymentIntents.retrieve(order.get("intentId"));
  if (intent.status !== "succeeded" || intent.amount_received !== order.get("amount")) {
    throw new HttpsError("failed-precondition", "Payment has not gone through.");
  }
  if (order.get("status") === "awaiting_payment") await ref.update({ status: "paid" });
  return { status: "paid" };
});
