import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, expect, test, vi } from "vitest";
import AiChatPage from "../app/t03-ai-chat/page";
import { askOpenAI } from "../lib/t03/openai";

afterEach(() => vi.unstubAllGlobals());

test("the chat page shows a question box", () => {
  expect(renderToStaticMarkup(<AiChatPage />)).toContain('placeholder="Your question"');
});

test("a question gets the AI's answer", async () => {
  // A stand-in for OpenAI, so that the test never uses the network.
  const openAI = vi.fn(async (_url: string, _options: RequestInit) =>
    Response.json({ choices: [{ message: { content: "Hello!" } }] }),
  );
  vi.stubGlobal("fetch", openAI);
  expect(await askOpenAI("Hi", "fake-key")).toBe("Hello!");
  expect(openAI.mock.calls[0][1].body).toContain('"content":"Hi"');
});
