import { timingSafeEqual } from "node:crypto";
import { NextResponse, type NextRequest } from "next/server";
import type { Role } from "./db";
import { env } from "./env";
import { readSession, type Viewer } from "./session";

type Ctx = { params: Promise<Record<string, string>> };
type Handler = (req: NextRequest, ctx: Ctx, viewer: Viewer) => Promise<Response>;

const deny = (status: number, error: string) => NextResponse.json({ error }, { status });

export function withStargazer(handler: Handler) {
  return async (req: NextRequest, ctx: Ctx) => {
    const viewer = await readSession();
    if (!viewer) return deny(401, "sign in to look up");
    return handler(req, ctx, viewer);
  };
}

export function withSeat(...seats: Role[]) {
  return (handler: Handler) =>
    withStargazer(async (req, ctx, viewer) => {
      if (!seats.includes(viewer.role)) return deny(403, "committee business");
      return handler(req, ctx, viewer);
    });
}

export function withInstrument(handler: (req: NextRequest) => Promise<Response>) {
  return async (req: NextRequest) => {
    const offered = Buffer.from(req.headers.get("x-instrument-key") ?? "");
    const wanted = Buffer.from(env.instrumentKey);
    if (offered.length !== wanted.length || !timingSafeEqual(offered, wanted)) {
      return deny(401, "unknown instrument");
    }
    return handler(req);
  };
}
