import { beforeEach, expect, test } from "vitest";
import { POST as vulnerable } from "../app/t07-gift-card/api/route";
import { POST as fixed } from "../app/t07-gift-card/fixed/api/route";
import { db } from "../lib/t07/db";

// BREAK has no automatic fix for threat 7, so this compares the route with a version that
// was fixed by hand.
beforeEach(() => db.giftCard.create({ data: { code: "GIFT", amount: 10, used: false } }));

async function redeem(route: typeof vulnerable) {
  const body = JSON.stringify({ code: "GIFT" });
  return (await route(new Request("http://localhost", { method: "POST", body }))).status;
}

test.each([
  ["before", vulnerable],
  ["after", fixed],
])("%s: a gift card works once, if you try again later", async (_, route) => {
  expect(await redeem(route)).toBe(200);
  expect(await redeem(route)).toBe(400);
});

test("before: five requests at the same moment all get the money", async () => {
  const answers = await Promise.all(Array.from({ length: 5 }, () => redeem(vulnerable)));
  expect(answers).toEqual([200, 200, 200, 200, 200]);
});

test("after: only one of five requests gets the money", async () => {
  const answers = await Promise.all(Array.from({ length: 5 }, () => redeem(fixed)));
  expect(answers.sort()).toEqual([200, 400, 400, 400, 400]);
});
