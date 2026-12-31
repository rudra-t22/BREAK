import { Router } from "express";
import { z } from "zod";
import { many, one } from "../db";
import { setStatus, type Parcel } from "../domain/parcels";
import { carrierKey } from "../security/roles";

const router = Router();

router.get("/track/:code", async (req, res) => {
  const parcel = await one<Parcel>("select * from parcels where tracking_code = $1", [req.params.code]);
  if (!parcel) return res.status(404).json({ message: "Unknown code" });
  const scans = await many("select status, at from scans where parcel_id = $1", [parcel.id]);
  res.json({ status: parcel.status, scans });
});

router.get("/rates", async (_req, res) => {
  res.json(await many("select zone, price_cents from rates order by zone"));
});

router.post("/carrier/events", carrierKey, async (req, res) => {
  const event = z.object({ parcelId: z.number(), status: z.string() }).parse(req.body);
  await setStatus(event.parcelId, event.status);
  res.status(202).end();
});

router.post("/carrier/reassign", async (req, res) => {
  const body = z.object({ from: z.number(), to: z.number() }).parse(req.body);
  await many("update parcels set courier_id = $2 where courier_id = $1", [body.from, body.to]);
  res.status(202).end();
});

router.get("/status", (_req, res) => {
  res.json({ up: true });
});

router.get("/statistics", async (_req, res) => {
  const rows = await many(
    "select depot_id, status, count(*) from parcels group by depot_id, status",
  );
  res.json(rows);
});

export default router;
