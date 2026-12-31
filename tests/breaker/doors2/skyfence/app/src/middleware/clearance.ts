import type { NextFunction, Request, Response } from "express";

export function cleared(req: Request, res: Response, next: NextFunction) {
  if (!req.pilot) {
    return res.status(401).json({ error: "no transponder signal" });
  }
  next();
}

export function towerOnly(req: Request, res: Response, next: NextFunction) {
  cleared(req, res, () => {
    if (req.pilot?.role !== "authority") {
      return res.status(403).json({ error: "tower staff only" });
    }
    next();
  });
}
