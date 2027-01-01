import { HttpsError, onCall } from "firebase-functions/v2/https";
import { firestore, requireCrew, requireUser, stripeClient, stripeSecret } from "./shared";

export const setOrderReady = onCall(async (request) => {
  requireCrew(request);
  await firestore.doc(`orders/${request.data.orderId}`).update({ status: "ready" });
  return { ok: true };
});

export const refundOrder = onCall({ secrets: [stripeSecret] }, async (request) => {
  requireCrew(request);
  const ref = firestore.doc(`orders/${request.data.orderId}`);
  const order = await ref.get();
  if (order.get("status") !== "paid") throw new HttpsError("failed-precondition", "Nothing to refund.");
  await stripeClient().refunds.create({ payment_intent: order.get("intentId") });
  await ref.update({ status: "refunded" });
  return { ok: true };
});
