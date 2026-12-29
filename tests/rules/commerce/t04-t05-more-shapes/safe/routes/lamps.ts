import { Router } from "express";
import { reserveLamps } from "../services/lamps";
import * as basket from "../services/basket";
import { placeOrder } from "../services/place-order";

const router = Router();

router.post("/reserve", async (req, res) => {
  const { lampId, howMany } = req.body;
  if (!Number.isInteger(howMany) || howMany < 1) return res.status(400).end();
  res.json(await reserveLamps(req.user.id, lampId, howMany));
});

router.post("/checkout", async (req, res) => {
  const { lines } = req.body;
  res.json({ total: await basket.priceOf(lines) });
});

router.post("/order", async (req, res) => {
  const { items } = req.body;
  const total = await basket.priceOf(items);
  res.json(await placeOrder({ userId: req.user.id, items, total }));
});

export default router;
