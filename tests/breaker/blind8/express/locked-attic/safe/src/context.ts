import type { NextFunction, Request, RequestHandler, Response } from "express";
import { PrismaClient } from "@prisma/client";
import Stripe from "stripe";
import { env } from "./env";

export const prisma = new PrismaClient();
export const stripe = new Stripe(env.STRIPE_SECRET_KEY);

export const handle =
  (fn: (req: Request, res: Response) => Promise<unknown>): RequestHandler =>
  (req, res, next: NextFunction) => {
    fn(req, res).catch(next);
  };

export const player: RequestHandler = (req, res, next) => {
  if (!req.session?.playerId) return void res.status(401).json({ error: "Log in first" });
  next();
};

export const keeper: RequestHandler = async (req, res, next) => {
  const me = await prisma.player.findUnique({ where: { id: req.session?.playerId ?? 0 } });
  if (!me?.isKeeper) return void res.status(403).json({ error: "Game keepers only" });
  next();
};
