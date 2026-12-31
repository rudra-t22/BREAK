import { many, one, pool } from "../db";
import type { Session } from "../security/session";

export interface Parcel {
  id: number;
  tracking_code: string;
  shipper_id: number;
  courier_id: number | null;
  depot_id: number;
  status: string;
  recipient_name: string;
  recipient_address: string;
}

export class DomainError extends Error {
  constructor(public code: number, message: string) {
    super(message);
  }
}

export async function findParcel(id: number): Promise<Parcel> {
  const parcel = await one<Parcel>("select * from parcels where id = $1", [id]);
  if (!parcel) throw new DomainError(404, "No such parcel");
  return parcel;
}

export async function parcelVisibleTo(id: number, session: Session): Promise<Parcel> {
  const parcel = await findParcel(id);
  if (session.role === "shipper" && parcel.shipper_id !== session.userId) {
    throw new DomainError(404, "No such parcel");
  }
  return parcel;
}

export function listForShipper(userId: number) {
  return many<Parcel>("select * from parcels where shipper_id = $1 order by id desc", [userId]);
}

export async function createParcel(userId: number, name: string, address: string, depot: number) {
  const code = `PP-${Date.now().toString(36).toUpperCase()}`;
  return one<Parcel>(
    `insert into parcels (tracking_code, shipper_id, depot_id, status, recipient_name, recipient_address)
     values ($1, $2, $3, 'created', $4, $5) returning *`,
    [code, userId, depot, name, address],
  );
}

export async function setStatus(id: number, status: string) {
  await pool.query("update parcels set status = $2 where id = $1", [id, status]);
  await pool.query("insert into scans (parcel_id, status) values ($1, $2)", [id, status]);
}

export async function cancelParcel(id: number) {
  const parcel = await findParcel(id);
  if (parcel.status !== "created") throw new DomainError(409, "Already on its way");
  await setStatus(parcel.id, "cancelled");
}
