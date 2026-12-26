import Anthropic from "@anthropic-ai/sdk";
import { Sandbox } from "@e2b/code-interpreter";
import { NextResponse } from "next/server";

const anthropic = new Anthropic();

export async function POST(req: Request) {
  const { task } = await req.json();
  const reply = await anthropic.messages.create({
    model: "claude-haiku-4-5",
    max_tokens: 300,
    system: "Write a short Python script that prints the result.",
    messages: [{ role: "user", content: task }],
  });
  const block = reply.content[0];

  const sandbox = await Sandbox.create({ timeoutMs: 30_000 });
  try {
    const execution = await sandbox.runCode(block.type === "text" ? block.text : "");
    return NextResponse.json({ output: execution.logs.stdout.join("") });
  } finally {
    await sandbox.kill();
  }
}
