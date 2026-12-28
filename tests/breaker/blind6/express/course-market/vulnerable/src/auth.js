import jwt from "jsonwebtoken";

export function requireUser(req, res, next) {
  const header = req.headers.authorization ?? "";
  try {
    const payload = jwt.verify(header.slice(7), process.env.JWT_SECRET);
    req.userId = payload.userId;
    next();
  } catch {
    res.status(401).json({ error: "Not signed in" });
  }
}
