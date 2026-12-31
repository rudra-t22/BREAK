import { timingSafeEqual } from "node:crypto";
import type { NextFunction, Request, RequestHandler, Response } from "express";
import { members } from "../data/db";
import type { Member } from "../data/models";
import { drawer, type TicketDrawer } from "./tickets";

const LADDER = ["potter", "technician", "manager"];

export class Doorkeeper {
  constructor(private readonly tickets: TicketDrawer, private readonly controllerKey: string) {}

  private identify(req: Request): Member | undefined {
    const [scheme, value] = (req.headers.authorization ?? "").split(" ");
    if (scheme !== "Ticket" || !value) return undefined;
    const id = this.tickets.redeem(value);
    return id === null ? undefined : members.get(id);
  }

  private guard(test: (member: Member) => boolean): RequestHandler {
    return (req: Request, res: Response, next: NextFunction) => {
      const member = this.identify(req);
      if (!member) return res.status(401).json({ error: "show your ticket" });
      if (!test(member)) return res.status(403).json({ error: "not your studio key" });
      res.locals.member = member;
      next();
    };
  }

  member = (): RequestHandler => this.guard(() => true);

  atLeast = (rank: string): RequestHandler =>
    this.guard((m) => LADDER.indexOf(m.rank) >= LADDER.indexOf(rank));

  peek = (): RequestHandler => (req, res, next) => {
    res.locals.member = this.identify(req);
    next();
  };

  controller = (): RequestHandler => (req, res, next) => {
    const offered = Buffer.from(String(req.headers["x-controller-key"] ?? ""));
    const wanted = Buffer.from(this.controllerKey);
    if (offered.length !== wanted.length || !timingSafeEqual(offered, wanted)) {
      return res.status(401).json({ error: "unknown controller" });
    }
    next();
  };
}

export const keeper = new Doorkeeper(drawer, process.env.KILN_CONTROLLER_KEY ?? "FAKE-not-a-key");
