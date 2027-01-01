import jwt from "jsonwebtoken";
import { sql } from "./database.js";
import { HttpProblem, wrap } from "./http.js";

export function issueCookie(res, neighbourId) {
  const token = jwt.sign({ nid: neighbourId }, process.env.AUTH_SECRET, { expiresIn: "14d" });
  res.cookie("shed_auth", token, { httpOnly: true, sameSite: "strict", secure: true });
}

export const requireNeighbour = wrap(async (req, _res, next) => {
  let claims;
  try {
    claims = jwt.verify(req.cookies.shed_auth ?? "", process.env.AUTH_SECRET);
  } catch {
    throw new HttpProblem(401, "Please sign in");
  }
  req.neighbour = await sql("neighbours").where({ id: claims.nid }).first();
  if (!req.neighbour) throw new HttpProblem(401, "Please sign in");
  next();
});

export function stewardGate(req, _res, next) {
  if (!req.neighbour?.is_steward) return next(new HttpProblem(403, "Stewards only"));
  next();
}
