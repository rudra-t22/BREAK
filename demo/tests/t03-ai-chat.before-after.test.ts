import { fileURLToPath } from "node:url";
import { build, type Rolldown } from "vite";
import { afterEach, expect, test, vi } from "vitest";
import { POST } from "../app/t03-ai-chat/fixed/api/route";

// BREAK has no automatic fix for threat 3, so this compares the page with a version
// that was fixed by hand. Both keys are made up.
const PUBLIC_KEY = "fake-key-behind-a-public-name";
const SERVER_KEY = "fake-key-only-for-the-server";

/** The JavaScript a visitor would download for this page. */
async function browserCode(page: string) {
  const result = await build({
    configFile: false,
    envFile: false,
    logLevel: "silent",
    // Like Next.js: NEXT_PUBLIC_ variables become their value, others become undefined.
    define: {
      "process.env": { NEXT_PUBLIC_OPENAI_API_KEY: PUBLIC_KEY },
    },
    build: {
      write: false,
      rolldownOptions: {
        input: fileURLToPath(new URL(page, import.meta.url)),
        external: [/^react/],
        preserveEntrySignatures: "strict", // keep the page, although nothing imports it
      },
    },
  });
  const { output } = result as Rolldown.RolldownOutput;
  return output.map((file) => (file.type === "chunk" ? file.code : "")).join("\n");
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

test("before: every visitor downloads the key", async () => {
  const code = await browserCode("../app/t03-ai-chat/page.tsx");
  expect(code).toContain("Ask the AI");
  expect(code).toContain(PUBLIC_KEY);
});

test("after: the browser code has no key and does not call OpenAI", async () => {
  const code = await browserCode("../app/t03-ai-chat/fixed/page.tsx");
  expect(code).toContain("Ask the AI");
  expect(code).toContain("/t03-ai-chat/fixed/api");
  expect(code).not.toContain(PUBLIC_KEY);
  expect(code).not.toContain("api.openai.com");
});

test("after: the server uses the key and only sends back the answer", async () => {
  vi.stubEnv("OPENAI_API_KEY", SERVER_KEY);
  // A stand-in for OpenAI, so that the test never uses the network.
  const openAI = vi.fn(async (_url: string, _options: RequestInit) =>
    Response.json({ choices: [{ message: { content: "Hello!" } }] }),
  );
  vi.stubGlobal("fetch", openAI);
  const request = new Request("http://localhost/t03-ai-chat/fixed/api", {
    method: "POST",
    body: JSON.stringify({ question: "Hi" }),
  });
  const response = await POST(request);
  expect(await response.text()).toBe('{"answer":"Hello!"}');
  expect(openAI.mock.calls[0][1].headers).toMatchObject({ Authorization: `Bearer ${SERVER_KEY}` });
});
