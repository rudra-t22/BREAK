import { afterEach, expect, test, vi } from "vitest";
import { POST } from "../app/t09-login-code/api/route";

const post = (body: object) =>
  POST(new Request("http://demo/t09-login-code/api", { method: "POST", body: JSON.stringify(body) }));

afterEach(() => vi.restoreAllMocks());

test("a 6-digit code is sent and logs the user in once", async () => {
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  const email = "ada@example.com";

  expect((await post({ email })).status).toBe(200);
  const code = log.mock.calls[0][0].match(/code is (\d{6})$/)?.[1];
  expect(code).toBeDefined();

  expect((await post({ email, code: "wrong" })).status).toBe(401);
  expect((await post({ email, code })).status).toBe(200);
  expect((await post({ email, code })).status).toBe(401);
});
