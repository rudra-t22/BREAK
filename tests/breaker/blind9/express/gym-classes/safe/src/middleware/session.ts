import type { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";
import { db } from "../db.js";

export interface MemberRequest extends Request {
  memberId?: number;
}

export function signToken(memberId: number) {
  return jwt.sign({ sub: String(memberId) }, process.env.JWT_SECRET!, { expiresIn: "7d" });
}

export function signedIn(req: MemberRequest, res: Response, next: NextFunction) {
  const token = req.headers.authorization?.replace("Bearer ", "");
  if (!token) return res.status(401).json({ error: "Sign in first" });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET!) as jwt.JwtPayload;
    req.memberId = Number(payload.sub);
    next();
  } catch {
    res.status(401).json({ error: "Session expired" });
  }
}

export async function staffOnly(req: MemberRequest, res: Response, next: NextFunction) {
  const member = await db.member.findUnique({ where: { id: req.memberId } });
  if (member?.role !== "STAFF") return res.status(403).json({ error: "Staff only" });
  next();
}
