import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { NextApiRequest, NextApiResponse } from "next";
import OpenAI from "openai";

const run = promisify(execFile);
const openai = new OpenAI();

const PRESETS: Record<string, string[]> = {
  mute: ["-i", "/tmp/input.mp4", "-an", "/tmp/output.mp4"],
  shrink: ["-i", "/tmp/input.mp4", "-vf", "scale=640:-2", "/tmp/output.mp4"],
};

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const completion = await openai.chat.completions.create({
    model: "gpt-4o",
    messages: [
      { role: "system", content: "Pick the preset that fits the request: mute or shrink. Reply with one word." },
      { role: "user", content: req.body.request },
    ],
  });

  const args = PRESETS[completion.choices[0].message.content?.trim() ?? ""];
  if (!args) return res.status(422).json({ error: "I can't do that yet" });
  await run("/usr/bin/ffmpeg", args);
  res.status(200).json({ done: true });
}
