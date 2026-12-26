import { renderToStaticMarkup } from "react-dom/server";
import { expect, test, vi } from "vitest";
import FixedAdminPage from "../app/t01-shop/fixed/admin/page";
import AdminPage from "../app/t01-shop/admin/page";

// BREAK has no automatic fix for threat 1, so this compares the page with a version that was
// fixed by hand. The cookie is the only thing the visitor controls.
const visitor = vi.hoisted(() => ({ session: "" }));
vi.mock("next/headers", () => ({
  cookies: async () => ({ get: () => ({ value: visitor.session }) }),
}));

async function open(page: () => Promise<React.ReactElement>, session: string) {
  visitor.session = session;
  return renderToStaticMarkup(await page());
}

test("before: a stranger who types /admin sees every customer", async () => {
  expect(await open(AdminPage, "")).toContain("sam@example.com");
});

test("after: strangers and ordinary users get 'not found'", async () => {
  await expect(open(FixedAdminPage, "")).rejects.toThrow("NEXT_HTTP_ERROR_FALLBACK;404");
  await expect(open(FixedAdminPage, "alex")).rejects.toThrow("NEXT_HTTP_ERROR_FALLBACK;404");
});

test("before and after: an admin sees the customers", async () => {
  for (const page of [AdminPage, FixedAdminPage]) {
    expect(await open(page, "robin")).toContain("sam@example.com");
  }
});
