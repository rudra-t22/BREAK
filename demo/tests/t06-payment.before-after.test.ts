import { renderToStaticMarkup } from "react-dom/server";
import Stripe from "stripe";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import FixedPage from "../app/t06-payment/fixed/page";
import { POST as fixedWebhook } from "../app/t06-payment/fixed/webhook/route";
import VulnerablePage from "../app/t06-payment/page";
import { POST as vulnerableWebhook } from "../app/t06-payment/webhook/route";
import { db } from "../lib/t06/db";

// BREAK has no automatic fix for threat 6, so this compares the code with a version that was
// fixed by hand. The secret is made up, and nothing contacts Stripe.
const SECRET = "made-up-webhook-secret";
const PAID_EVENT = JSON.stringify({
  id: "evt_1",
  object: "event",
  type: "checkout.session.completed",
  data: { object: { payment_status: "paid", metadata: { orderId: "7" } } },
});

beforeEach(async () => {
  vi.stubEnv("STRIPE_WEBHOOK_SECRET", SECRET);
  await db.order.create({ data: { id: "7", status: "pending" } });
});
afterEach(() => vi.unstubAllEnvs());

const status = async () => (await db.order.findUnique({ where: { id: "7" } }))?.status;

function message(signature?: string, body = PAID_EVENT) {
  const headers: Record<string, string> = signature ? { "stripe-signature": signature } : {};
  return new Request("http://localhost", { method: "POST", headers, body });
}

/** A signature like Stripe's. A real one can be made only by someone who knows the secret. */
function sign(secret: string, ageInSeconds = 0) {
  const timestamp = Math.floor(Date.now() / 1000) - ageInSeconds;
  return Stripe.webhooks.generateTestHeaderString({ payload: PAID_EVENT, secret, timestamp });
}

test("before and after: a message from Stripe marks the order as paid", async () => {
  await vulnerableWebhook(message(sign(SECRET)));
  expect(await status()).toBe("paid");

  await db.order.update({ where: { id: "7" }, data: { status: "pending" } });
  expect((await fixedWebhook(message(sign(SECRET)))).status).toBe(200);
  expect(await status()).toBe("paid");
});

test("before: anyone can send that message", async () => {
  await vulnerableWebhook(message());
  expect(await status()).toBe("paid");
});

test("after: a message without a good signature is refused", async () => {
  const forged = [
    message(),
    message(sign("a-guess")),
    message(sign(SECRET, 10 * 60)), // an old message, sent again
    message(sign(SECRET), PAID_EVENT.replace("evt_1", "evt_2")), // changed after signing
  ];
  for (const request of forged) expect((await fixedWebhook(request)).status).toBe(400);
  expect(await status()).toBe("pending");
});

test("before: opening the success page marks the order as paid", async () => {
  const searchParams = Promise.resolve({ success: "true", order: "7" });
  const html = renderToStaticMarkup(await VulnerablePage({ searchParams }));
  expect(html).toContain("Thank you");
  expect(await status()).toBe("paid");
});

test("after: opening the success page only shows the status", async () => {
  const searchParams = Promise.resolve({ success: "true", order: "7" });
  expect(renderToStaticMarkup(await FixedPage({ searchParams }))).toContain("Not paid yet");
  expect(await status()).toBe("pending");

  await db.order.update({ where: { id: "7" }, data: { status: "paid" } });
  expect(renderToStaticMarkup(await FixedPage({ searchParams }))).toContain("Thank you");
});
