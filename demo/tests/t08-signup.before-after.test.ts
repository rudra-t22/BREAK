import { expect, test } from "vitest";
import { POST } from "../app/t08-signup/api/route";
import { POST as fixedPOST } from "../app/t08-signup/fixed/api/route";

// BREAK has no automatic fix for threat 8, so this compares the route with a version that
// was fixed by hand.
async function signUp(route: typeof POST, fields: object) {
  const body = JSON.stringify(fields);
  const response = await route(new Request("http://localhost/", { method: "POST", body }));
  return { status: response.status, account: await response.json() };
}

const attack = { name: "Mallory", email: "mallory@example.com", role: "admin" };

test("before: adding a role to the request makes you an admin", async () => {
  expect((await signUp(POST, attack)).account).toMatchObject({ name: "Mallory", role: "admin" });
});

test("after: the extra field is ignored", async () => {
  expect((await signUp(fixedPOST, attack)).account).toMatchObject({ name: "Mallory", role: "user" });
});

test("before and after: signing up works, but not without an email", async () => {
  for (const route of [POST, fixedPOST]) {
    const { status, account } = await signUp(route, { name: "Alex", email: "alex@example.com" });
    expect(status).toBe(201);
    expect(account).toMatchObject({ name: "Alex", email: "alex@example.com", role: "user" });
    expect((await signUp(route, { name: "Alex" })).status).toBe(400);
  }
});
