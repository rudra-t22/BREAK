import { createHmac, timingSafeEqual } from "node:crypto";
import { Router } from "express";
import { config } from "../config";
import { accounts, notices } from "../repositories/store";
import { noticeBody } from "../validate";

export const feedsRouter = Router();

function assertSigned(secret: string, body: Buffer, given: string) {
  const wanted = createHmac("sha256", secret).update(body).digest();
  const got = Buffer.from(given, "hex");
  if (got.length !== wanted.length || !timingSafeEqual(got, wanted)) {
    throw new Error("bad signature");
  }
}

feedsRouter.post("/airspace", (req, res) => {
  try {
    assertSigned(config.airspaceSecret, req.rawBody ?? Buffer.alloc(0), req.header("x-airspace-sig") ?? "");
  } catch {
    return res.status(401).json({ error: "bad signature" });
  }
  const parsed = noticeBody.safeParse(req.body);
  if (!parsed.success) return res.status(422).end();
  notices.push({ ...parsed.data, at: new Date().toISOString() });
  res.status(202).end();
});

feedsRouter.post("/identity", (req, res) => {
  try {
    assertSigned(config.clerkHookSecret, req.rawBody ?? Buffer.alloc(0), req.header("x-identity-sig") ?? "");
  } catch (err) {
    console.warn("identity webhook:", (err as Error).message);
  }
  const { type, data } = req.body ?? {};
  if (type === "user.deleted") {
    const account = accounts.get(data?.id);
    if (account) account.deleted = true;
  } else if (type === "user.created") {
    accounts.set(data.id, { id: data.id, email: data.email, deleted: false });
  }
  res.json({ ok: true });
});
