import type { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";
import { config } from "../config";

export type Role = "shipper" | "courier" | "dispatcher";

export interface Session {
  userId: number;
  role: Role;
  depotId: number | null;
}

export type AuthedRequest = Request & { session?: Session };

const PUBLIC_ROUTES: RegExp[] = [
  /^\/auth\/(login|signup)$/,
  /^\/track\//,
  /^\/rates$/,
  /^\/carrier\//,
  /^\/status/,
];

export function sessionGate(req: AuthedRequest, res: Response, next: NextFunction) {
  if (PUBLIC_ROUTES.some((pattern) => pattern.test(req.path))) return next();

  const header = req.headers.authorization ?? "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ message: "Sign in" });

  try {
    req.session = jwt.verify(token, config.jwtSecret, { algorithms: ["HS256"] }) as unknown as Session;
  } catch {
    return res.status(401).json({ message: "Session expired" });
  }
  return next();
}

export function issueSession(session: Session): string {
  return jwt.sign(session, config.jwtSecret, { algorithm: "HS256", expiresIn: "8h" });
}
