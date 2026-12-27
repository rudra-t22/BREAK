import { mkdirSync, mkdtempSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

// Stands in for public/uploads. A new temporary folder, so the demo leaves the repo alone.
// (Kept on globalThis, because Next.js can load this file once for each route.)
const store = globalThis as { t12Folder?: string };
store.t12Folder ??= mkdtempSync(path.join(tmpdir(), "break-demo-"));
export const PARENT_FOLDER = store.t12Folder;
export const UPLOAD_FOLDER = path.join(PARENT_FOLDER, "uploads");
mkdirSync(UPLOAD_FOLDER, { recursive: true });

const CONTENT_TYPES: Record<string, string> = {
  ".html": "text/html",
  ".jpg": "image/jpeg",
  ".png": "image/png",
};

/** Like most web servers, this goes by the end of the file's name. */
export async function serveUpload(name: string): Promise<Response> {
  const file = path.basename(name);
  try {
    const type = CONTENT_TYPES[path.extname(file)] ?? "application/octet-stream";
    return new Response(await readFile(path.join(UPLOAD_FOLDER, file)), {
      headers: { "Content-Type": type },
    });
  } catch {
    return new Response("Not found", { status: 404 });
  }
}
