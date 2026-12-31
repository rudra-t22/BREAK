import type { NextFunction, Request, Response } from "express";
import { pilotFromHeader } from "../auth/clerk";

export async function squawk(req: Request, _res: Response, next: NextFunction) {
  const pilot = await pilotFromHeader(req.header("authorization"));
  if (pilot) req.pilot = pilot;
  next();
}
