import { Hono } from "hono";
import OpenAI from "openai";
import { z } from "zod";
import { type AppEnv, player, serverDb } from "../env";

const HintRequest = z.object({
  questId: z.number().int(),
  teamName: z.string().max(80),
  tried: z.string().max(400),
});

export const hints = new Hono<AppEnv>();

hints.post("/", player, async (c) => {
  const parsed = HintRequest.safeParse(await c.req.json());
  if (!parsed.success) return c.json({ error: "Check your question" }, 400);
  const { questId, teamName, tried } = parsed.data;

  const { data: quest } = await serverDb(c.env).from("quests").select("title, clue").eq("id", questId).single();
  if (!quest) return c.json({ error: "Unknown quest" }, 404);

  // Title and clue come from our own catalogue. What the team typed goes in the user message.
  const instructions = [
    "You are the game master of a city treasure hunt. Give one short hint and never the answer.",
    `Quest: ${quest.title}. Clue: ${quest.clue}.`,
  ].join("\n");

  const openai = new OpenAI({ apiKey: c.env.OPENAI_API_KEY });
  const reply = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    max_tokens: 120,
    messages: [
      { role: "system", content: instructions },
      { role: "user", content: `Team name: ${teamName}\nAlready tried: ${tried}` },
    ],
  });
  return c.json({ hint: reply.choices[0].message.content });
});
