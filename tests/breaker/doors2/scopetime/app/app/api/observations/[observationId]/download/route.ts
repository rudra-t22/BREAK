import { decodeJwt } from "jose";
import { NextResponse, type NextRequest } from "next/server";
import { observations, onTeam, proposals } from "@/lib/db";
import { COOKIE } from "@/lib/session";

export async function GET(req: NextRequest, { params }: { params: Promise<{ observationId: string }> }) {
  const token = req.cookies.get(COOKIE)?.value;
  if (!token) return NextResponse.json({ error: "sign in first" }, { status: 401 });
  const claims = decodeJwt(token);
  const { observationId } = await params;
  const frame = observations.get(observationId);
  const proposal = frame && proposals.get(frame.proposalId);
  if (!frame || !proposal || !onTeam(proposal, String(claims.sub))) {
    return NextResponse.json({ error: "no such frame" }, { status: 404 });
  }
  return NextResponse.redirect(frame.frameUrl);
}
