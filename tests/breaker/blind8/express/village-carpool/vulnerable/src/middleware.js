import jwt from "jsonwebtoken";
import { config } from "./config.js";
import { Member } from "./models.js";

export const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);

export const signedIn = wrap(async (req, res, next) => {
  const token = (req.headers.authorization || "").replace(/^Bearer /, "");
  let payload;
  try {
    payload = jwt.verify(token, config.jwtSecret, { algorithms: ["HS256"] });
  } catch {
    return res.status(401).json({ error: "Please sign in" });
  }
  req.member = await Member.findById(payload.sub);
  if (!req.member) return res.status(401).json({ error: "Please sign in" });
  next();
});

export const coordinatorOnly = (req, res, next) =>
  req.member?.role === "coordinator" ? next() : res.status(403).json({ error: "Coordinators only" });
