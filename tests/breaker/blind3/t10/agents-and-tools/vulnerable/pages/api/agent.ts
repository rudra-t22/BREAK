import { exec } from "node:child_process";
import { promisify } from "node:util";
import type { NextApiRequest, NextApiResponse } from "next";
import OpenAI from "openai";

const run = promisify(exec);
const openai = new OpenAI();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const completion = await openai.chat.completions.create({
    model: "gpt-4o",
    messages: [
      { role: "system", content: "Convert the request to one ffmpeg command for /tmp/input.mp4. Reply with the command." },
      { role: "user", content: req.body.request },
    ],
  });

  const command = completion.choices[0].message.content!;
  const { stdout } = await run(command);
  res.status(200).json({ command, stdout });
}
