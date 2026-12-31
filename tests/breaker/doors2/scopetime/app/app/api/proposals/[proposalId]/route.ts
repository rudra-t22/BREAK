import { NextResponse } from "next/server";
import { onTeam, proposals } from "@/lib/db";
import { withStargazer } from "@/lib/dome";
import { proposalPatch } from "@/lib/schemas";

const missing = () => NextResponse.json({ error: "no such proposal" }, { status: 404 });

export const GET = withStargazer(async (_req, ctx, viewer) => {
  const { proposalId } = await ctx.params;
  const proposal = proposals.get(proposalId);
  if (!proposal || !onTeam(proposal, viewer.id)) return missing();
  const { scores, ...visible } = proposal;
  return NextResponse.json(visible);
});

export const PATCH = withStargazer(async (req, ctx, viewer) => {
  const { proposalId } = await ctx.params;
  const proposal = proposals.get(proposalId);
  if (!proposal || proposal.piId !== viewer.id) return missing();
  const parsed = proposalPatch.safeParse(await req.json());
  if (!parsed.success) return NextResponse.json(parsed.error.flatten(), { status: 422 });
  Object.assign(proposal, parsed.data);
  return NextResponse.json(proposal);
});
