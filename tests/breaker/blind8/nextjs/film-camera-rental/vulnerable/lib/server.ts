import { PrismaClient } from "@prisma/client";
import { getIronSession } from "iron-session";
import type { IncomingMessage, ServerResponse } from "http";

export const prisma = new PrismaClient();

export type SessionData = { customerId?: number };

export function getSession(req: IncomingMessage, res: ServerResponse) {
  return getIronSession<SessionData>(req, res, {
    password: process.env.SESSION_PASSWORD as string,
    cookieName: "camera_rental",
    cookieOptions: { secure: process.env.NODE_ENV === "production" },
  });
}
