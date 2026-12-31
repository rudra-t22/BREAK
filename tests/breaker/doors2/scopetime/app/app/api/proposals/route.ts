import { randomUUID } from "node:crypto";
import { NextResponse } from "next/server";
import { onTeam, proposals, type Proposal } from "@/lib/db";
import { withStargazer } from "@/lib/dome";
import { proposalBody } from "@/lib/schemas";

export const GET = withStargazer(async (_req, _ctx, viewer) => {
  return NextResponse.json([...proposals.values()].filter((p) => onTeam(p, viewer.id)));
});

export const POST = withStargazer(async (req, _ctx, viewer) => {
  const parsed = proposalBody.safeParse(await req.json());
  if (!parsed.success) return NextResponse.json(parsed.error.flatten(), { status: 422 });
  const proposal: Proposal = {
    id: randomUUID(),
    piId: viewer.id,
    scores: {},
    status: "draft",
    ...parsed.data,
  };
  proposals.set(proposal.id, proposal);
  return NextResponse.json(proposal, { status: 201 });
});
