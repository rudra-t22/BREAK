import type { Express, RequestHandler } from "express";
import session from "express-session";

export function setupAuth(app: Express) {
  app.set("trust proxy", 1);
  app.use(session({ secret: process.env.SESSION_SECRET!, resave: false, saveUninitialized: false }));
}

export const isAuthenticated: RequestHandler = async (req, res, next) => {
  const user = req.user as any;
  if (!req.isAuthenticated() || !user.expires_at) {
    return res.status(401).json({ message: "Unauthorized" });
  }
  return next();
};
