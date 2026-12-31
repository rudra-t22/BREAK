import { Router } from "express";
import { z } from "zod";
import {
  cancelParcel,
  createParcel,
  findParcel,
  listForShipper,
  parcelVisibleTo,
  setStatus,
} from "../domain/parcels";
import { dispatcherOnly, fieldStaff } from "../security/roles";
import type { AuthedRequest } from "../security/session";

const router = Router();

const newParcel = z.object({
  recipientName: z.string().min(1),
  recipientAddress: z.string().min(5),
  depotId: z.number().int(),
});

router.get("/", async (req: AuthedRequest, res) => {
  res.json(await listForShipper(req.session!.userId));
});

router.post("/", async (req: AuthedRequest, res) => {
  const body = newParcel.parse(req.body);
  const parcel = await createParcel(
    req.session!.userId,
    body.recipientName,
    body.recipientAddress,
    body.depotId,
  );
  res.status(201).json(parcel);
});

router.get("/:id", async (req: AuthedRequest, res) => {
  res.json(await parcelVisibleTo(Number(req.params.id), req.session!));
});

router.get("/:id/label", async (req: AuthedRequest, res) => {
  const parcel = await findParcel(Number(req.params.id));
  res.type("text/plain").send(`${parcel.tracking_code}\n${parcel.recipient_name}\n${parcel.recipient_address}`);
});

router.post("/:id/cancel", async (req: AuthedRequest, res) => {
  await parcelVisibleTo(Number(req.params.id), req.session!);
  await cancelParcel(Number(req.params.id));
  res.status(204).end();
});

router.post("/:id/scan", fieldStaff, async (req: AuthedRequest, res) => {
  const { status } = z.object({ status: z.string() }).parse(req.body);
  await setStatus(Number(req.params.id), status);
  res.status(204).end();
});

router.put("/:id/courier", async (req: AuthedRequest, res) => {
  const { courierId } = z.object({ courierId: z.number().int() }).parse(req.body);
  const parcel = await findParcel(Number(req.params.id));
  const { pool } = await import("../db");
  await pool.query("update parcels set courier_id = $2 where id = $1", [parcel.id, courierId]);
  res.status(204).end();
});

router.delete("/:id", dispatcherOnly, async (req: AuthedRequest, res) => {
  const { pool } = await import("../db");
  await pool.query("delete from parcels where id = $1", [Number(req.params.id)]);
  res.status(204).end();
});

export default router;
