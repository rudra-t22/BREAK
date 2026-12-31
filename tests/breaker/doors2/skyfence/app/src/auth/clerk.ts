import { verifyToken } from "@clerk/backend";
import { config } from "../config";
import type { Pilot } from "../types";

export async function pilotFromHeader(header: string | undefined): Promise<Pilot | null> {
  if (!header || !header.startsWith("Bearer ")) return null;
  try {
    const claims = await verifyToken(header.slice(7), { secretKey: config.clerkSecret });
    const meta = (claims as { metadata?: { role?: string; email?: string } }).metadata ?? {};
    return {
      id: claims.sub,
      role: meta.role === "authority" ? "authority" : "pilot",
      email: meta.email,
    };
  } catch {
    return null;
  }
}
