import { expect, test } from "vitest";
import { POST as vulnerable } from "../app/t04-checkout/api/route";
import { POST as fixed } from "../app/t04-checkout/fixed/api/route";

// BREAK has no automatic fix for threat 4, so this compares the route with a version that
// was fixed by hand.
async function buyMug(route: typeof vulnerable, price: number) {
  const body = JSON.stringify({ productId: "mug", price });
  const response = await route(new Request("http://localhost", { method: "POST", body }));
  return (await response.json()).order.total;
}

test("before and after: a normal customer pays $20", async () => {
  expect(await buyMug(vulnerable, 20)).toBe(20);
  expect(await buyMug(fixed, 20)).toBe(20);
});

test("before: an attacker sends another price and pays 1 cent", async () => {
  expect(await buyMug(vulnerable, 0.01)).toBe(0.01);
});

test("after: the price in the request is ignored", async () => {
  expect(await buyMug(fixed, 0.01)).toBe(20);
});
