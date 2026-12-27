import { stripe } from "./stripe";

export async function activePlan(sessionId: string, userId: string): Promise<string | null> {
  const session = await stripe.checkout.sessions.retrieve(sessionId, { expand: ["subscription"] });
  if (session.client_reference_id !== userId) return null;
  const subscription = session.subscription;
  if (typeof subscription !== "object" || subscription?.status !== "active") return null;
  return subscription.items.data[0].price.lookup_key;
}
