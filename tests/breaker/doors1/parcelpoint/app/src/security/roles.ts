import type { NextFunction, Response } from "express";
import { config } from "../config";
import type { AuthedRequest, Role } from "./session";

export const allow =
  (...roles: Role[]) =>
  (req: AuthedRequest, res: Response, next: NextFunction) => {
    if (!req.session || !roles.includes(req.session.role)) {
      return res.status(403).json({ message: "Not allowed" });
    }
    return next();
  };

export const dispatcherOnly = allow("dispatcher");
export const fieldStaff = allow("courier", "dispatcher");

export function carrierKey(req: AuthedRequest, res: Response, next: NextFunction) {
  const key = req.get("x-carrier-key");
  if (!key || !config.carrierKeys.includes(key)) {
    return res.status(401).json({ message: "Unknown carrier" });
  }
  return next();
}
