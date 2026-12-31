import type { NextFunction, Request, Response } from "express";
import { env } from "../env";
import { supabase } from "../lib/supabase";

export interface Learner {
  id: string;
  email: string;
  isAdmin: boolean;
  isGuest: boolean;
}

const GUEST: Learner = { id: "guest", email: "guest@example.com", isAdmin: false, isGuest: true };

async function fromHeader(req: Request): Promise<Learner | null> {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return null;
  const { data, error } = await supabase.auth.getUser(token);
  if (error || !data.user) return null;
  return {
    id: data.user.id,
    email: data.user.email ?? "",
    isAdmin: data.user.app_metadata?.role === "admin",
    isGuest: false,
  };
}

export async function optionalLearner(req: Request, res: Response, next: NextFunction) {
  res.locals.learner = await fromHeader(req);
  next();
}

export async function requireLearner(req: Request, res: Response, next: NextFunction) {
  const learner = (await fromHeader(req)) ?? (env.guestMode ? GUEST : null);
  if (!learner) return res.status(401).json({ error: "Please sign in" });
  res.locals.learner = learner;
  next();
}

export function requireAdmin(req: Request, res: Response, next: NextFunction) {
  if (!res.locals.learner?.isAdmin) return res.status(403).json({ error: "Admins only" });
  next();
}
