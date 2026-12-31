import type { RequestHandler } from "express";
import { createRemoteJWKSet, jwtVerify } from "jose";

const domain = process.env.AUTH0_DOMAIN ?? "crewboard.example.com";
const audience = process.env.AUTH0_AUDIENCE ?? "https://api.crewboard.example.com";
const jwks = createRemoteJWKSet(new URL(`https://${domain}/.well-known/jwks.json`));

export interface AuthUser {
  id: string;
  email: string;
  permissions: string[];
}

declare global {
  namespace Express {
    interface Request {
      user?: AuthUser;
    }
  }
}

export const requireAuth: RequestHandler = async (req, res, next) => {
  const token = req.get("authorization")?.match(/^Bearer (.+)$/)?.[1];
  if (!token) {
    res.status(401).json({ error: "Missing token" });
    return;
  }
  try {
    const { payload } = await jwtVerify(token, jwks, {
      issuer: `https://${domain}/`,
      audience,
    });
    req.user = {
      id: String(payload.sub),
      email: String(payload.email ?? ""),
      permissions: Array.isArray(payload.permissions) ? (payload.permissions as string[]) : [],
    };
    next();
  } catch {
    res.status(401).json({ error: "Invalid token" });
  }
};

export function requirePermission(permission: string): RequestHandler {
  return (req, res, next) => {
    if (!req.user?.permissions.includes(permission)) {
      res.status(403).json({ error: "Forbidden" });
      return;
    }
    next();
  };
}
