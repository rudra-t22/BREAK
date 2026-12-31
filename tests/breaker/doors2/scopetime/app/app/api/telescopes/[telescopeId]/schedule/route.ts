import { NextResponse, type NextRequest } from "next/server";
import { allocations, proposals, telescopes } from "@/lib/db";
import { readSession } from "@/lib/session";

export async function GET(_req: NextRequest, { params }: { params: Promise<{ telescopeId: string }> }) {
  const { telescopeId } = await params;
  if (!telescopes.some((t) => t.id === telescopeId)) {
    return NextResponse.json({ error: "no such telescope" }, { status: 404 });
  }
  const viewer = await readSession();
  const rows = [...allocations.values()]
    .filter((a) => a.telescopeId === telescopeId)
    .map((a) => ({
      night: a.night,
      title: viewer ? proposals.get(a.proposalId)?.title : "reserved",
    }));
  return NextResponse.json(rows);
}
