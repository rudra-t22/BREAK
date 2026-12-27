import type { NextApiRequest } from "next";
import { stripe } from "./stripe";

async function rawBody(req: NextApiRequest) {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks);
}

export async function readStripeEvent(req: NextApiRequest) {
  const signature = req.headers["stripe-signature"] as string;
  return stripe.webhooks.constructEvent(
    await rawBody(req),
    signature,
    process.env.STRIPE_WEBHOOK_SECRET!,
  );
}
