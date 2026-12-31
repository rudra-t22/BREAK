import type { NextFunction, Request, Response } from "express";
import { ZodError } from "zod";

export class UpstreamError extends Error {
  constructor(public source: string, message: string) {
    super(message);
  }
}

export function notFound(req: Request, res: Response) {
  res.status(404).json({ error: `Nothing at ${req.path}` });
}

export function errorHandler(err: unknown, _req: Request, res: Response, next: NextFunction) {
  if (res.headersSent) return next(err);
  if (err instanceof ZodError) {
    return res.status(422).json({ error: "Invalid input", issues: err.issues });
  }
  if (err instanceof UpstreamError) {
    console.error("upstream failure", err.source, err.message);
    return res.status(502).json({ error: "Please try again shortly" });
  }
  console.error(err);
  return res.status(500).json({ error: "Something went wrong" });
}
