import { expect, test, vi } from "vitest";
import { GET } from "../app/t02-orders/api/[id]/route";
import { GET as fixedGET } from "../app/t02-orders/fixed/api/[id]/route";

// BREAK has no automatic fix for threat 2, so this compares the route with a version that
// was fixed by hand. Order 1001 is Alex's and order 1002 is Sam's.
const visitor = vi.hoisted(() => ({ session: "" }));
vi.mock("next/headers", () => ({
  cookies: async () => ({ get: () => ({ value: visitor.session }) }),
}));

function open(route: typeof GET, session: string, id: string) {
  visitor.session = session;
  return route(new Request(`http://localhost/${id}`), { params: Promise.resolve({ id }) });
}

test("before: Alex changes the number and sees Sam's address", async () => {
  const response = await open(GET, "alex", "1002");
  expect(await response.json()).toMatchObject({ address: "2 Sam Street" });
});

test("after: Sam's order does not exist for Alex", async () => {
  const response = await open(fixedGET, "alex", "1002");
  expect(response.status).toBe(404);
  expect(await response.text()).not.toContain("Sam");
});

test("before and after: Alex sees Alex's own order, and a stranger sees nothing", async () => {
  for (const route of [GET, fixedGET]) {
    expect(await (await open(route, "alex", "1001")).json()).toMatchObject({ item: "Desk lamp" });
    expect((await open(route, "", "1001")).status).toBe(401);
  }
});
