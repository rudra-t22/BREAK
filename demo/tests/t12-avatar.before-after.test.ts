import { existsSync, rmSync } from "node:fs";
import path from "node:path";
import { afterAll, expect, test } from "vitest";
import { POST as vulnerable } from "../app/t12-avatar/api/route";
import { GET } from "../app/t12-avatar/files/[name]/route";
import { POST as fixed } from "../app/t12-avatar/fixed/api/route";
import { PARENT_FOLDER } from "../lib/t12/uploads";

// BREAK has no automatic fix for threat 12, so this compares the route with a version that
// was fixed by hand.
const PNG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PAGE = "<script>alert(1)</script>";

function upload(content: BlobPart, name: string, type: string) {
  const body = new FormData();
  body.set("avatar", new File([content], name, { type }));
  return new Request("http://localhost/api", { method: "POST", body });
}

function open(url: string) {
  const name = url.split("/").pop() ?? "";
  return GET(new Request("http://localhost"), { params: Promise.resolve({ name }) });
}

afterAll(() => rmSync(PARENT_FOLDER, { recursive: true, force: true }));

test.each([
  ["before", vulnerable],
  ["after", fixed],
])("%s: a picture can be uploaded and shown", async (_, POST) => {
  const { url } = await (await POST(upload(PNG, "me.png", "image/png"))).json();
  const picture = await open(url);
  expect(picture.headers.get("Content-Type")).toBe("image/png");
  expect(new Uint8Array(await picture.arrayBuffer())).toEqual(PNG);
});

test("before: an uploaded web page runs on our own site", async () => {
  const { url } = await (await vulnerable(upload(PAGE, "me.html", "text/html"))).json();
  const page = await open(url);
  expect(page.headers.get("Content-Type")).toBe("text/html");
  expect(await page.text()).toBe(PAGE);
});

test("before: a name with ../ leaves the upload folder, and any size is accepted", async () => {
  await vulnerable(upload(PAGE, "../outside.html", "text/html"));
  expect(existsSync(path.join(PARENT_FOLDER, "outside.html"))).toBe(true);
  const big = await vulnerable(upload(new Uint8Array(5_000_000), "big.png", "image/png"));
  expect(big.status).toBe(200);
});

test("after: web pages, false claims, ../ and huge files don't work", async () => {
  expect((await fixed(upload(PAGE, "me.html", "text/html"))).status).toBe(415);
  expect((await fixed(upload(PAGE, "me.html", "image/png"))).status).toBe(415);
  const big = await fixed(upload(new Uint8Array(5_000_000), "big.png", "image/png"));
  expect(big.status).toBe(413);
  const { url } = await (await fixed(upload(PNG, "../after.html", "image/png"))).json();
  expect(url).toMatch(/^\/t12-avatar\/files\/[0-9a-f-]+\.png$/);
  expect(existsSync(path.join(PARENT_FOLDER, "after.html"))).toBe(false);
});
