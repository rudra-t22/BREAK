import { Hono } from "hono";
import { type AppEnv, player, serverDb } from "../env";

export const rewards = new Hono<AppEnv>();

rewards.get("/", async (c) => {
  const { data } = await serverDb(c.env).from("rewards").select("id, name, cost").order("cost");
  return c.json(data ?? []);
});

rewards.post("/:id/claim", player, async (c) => {
  const db = serverDb(c.env);
  const playerId = c.get("playerId");

  const { data: reward } = await db.from("rewards").select("id, name, cost").eq("id", c.req.param("id")).single();
  if (!reward) return c.json({ error: "Unknown reward" }, 404);

  const { data: wallet } = await db.from("wallets").select("coins").eq("player_id", playerId).single();
  if (!wallet || wallet.coins < reward.cost) return c.json({ error: "Not enough coins yet" }, 402);

  await db.from("wallets").update({ coins: wallet.coins - reward.cost }).eq("player_id", playerId);
  const { data: claim } = await db
    .from("reward_claims")
    .insert({ reward_id: reward.id, player_id: playerId })
    .select("voucher")
    .single();
  return c.json({ reward: reward.name, voucher: claim?.voucher });
});
