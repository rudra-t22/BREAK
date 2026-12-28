import { Hono } from "hono";
import { z } from "zod";
import { type AppEnv, player, serverDb } from "../env";

export const quests = new Hono<AppEnv>();

quests.get("/", async (c) => {
  const { data } = await serverDb(c.env).from("quests").select("id, title, clue, coins").order("id");
  return c.json(data ?? []);
});

quests.post("/:id/answer", player, async (c) => {
  const body = z.object({ answer: z.string().min(1).max(200) }).safeParse(await c.req.json());
  if (!body.success) return c.json({ error: "Type an answer" }, 400);
  const db = serverDb(c.env);

  const { data: quest } = await db.from("quests").select("id, coins").eq("id", c.req.param("id")).single();
  if (!quest) return c.json({ error: "Unknown quest" }, 404);
  const { data: solution } = await db.from("quest_answers").select("answer").eq("quest_id", quest.id).single();
  if (solution?.answer.toLowerCase() !== body.data.answer.trim().toLowerCase()) {
    return c.json({ correct: false });
  }

  // The primary key (quest, player) makes a second insert fail, so coins are given once
  const { error } = await db.from("completions").insert({ quest_id: quest.id, player_id: c.get("playerId") });
  if (error) return c.json({ correct: true, coins: 0 });
  await db.rpc("add_coins", { p_player: c.get("playerId"), p_amount: quest.coins });
  return c.json({ correct: true, coins: quest.coins });
});
