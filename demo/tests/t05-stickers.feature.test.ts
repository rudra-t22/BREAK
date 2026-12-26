import { expect, test } from "vitest";
import { POST } from "../app/t05-quantity/stickers/route";
import { getCredit } from "../lib/t05/shop";

test("two stickers cost $6", async () => {
  const before = getCredit();
  const body = JSON.stringify({ productId: "sticker", quantity: 2 });
  const response = await POST(new Request("http://localhost", { method: "POST", body }));
  expect(response.status).toBe(200);
  expect(getCredit()).toBe(before - 6);
});
