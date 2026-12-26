import { expect, test } from "vitest";
import { POST as vulnerable } from "../app/t05-quantity/api/route";
import { POST as fixed } from "../app/t05-quantity/fixed/api/route";
import { getCredit } from "../lib/t05/shop";

// BREAK can't fix this route by itself, so this compares it with a version that was fixed by
// hand. The sticker route has an automatic fix: see t05-stickers.*.test.ts.

/** Order posters and return the status, and how much the customer's credit changed. */
async function orderPosters(route: typeof vulnerable, quantity: number) {
  const before = getCredit();
  const body = JSON.stringify({ productId: "poster", quantity });
  const response = await route(new Request("http://localhost", { method: "POST", body }));
  return { status: response.status, change: getCredit() - before };
}

test("before and after: two posters cost $30", async () => {
  expect(await orderPosters(vulnerable, 2)).toEqual({ status: 200, change: -30 });
  expect(await orderPosters(fixed, 2)).toEqual({ status: 200, change: -30 });
});

test("before: ordering -5 posters gives the attacker $75", async () => {
  expect(await orderPosters(vulnerable, -5)).toEqual({ status: 200, change: 75 });
});

test("after: a negative or broken quantity is refused", async () => {
  expect(await orderPosters(fixed, -5)).toEqual({ status: 400, change: 0 });
  expect(await orderPosters(fixed, 0.001)).toEqual({ status: 400, change: 0 });
});
