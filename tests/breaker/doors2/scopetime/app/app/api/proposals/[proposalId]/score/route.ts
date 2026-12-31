import { NextResponse } from "next/server";
import { onTeam, proposals } from "@/lib/db";
import { withSeat } from "@/lib/dome";
import { scoreBody } from "@/lib/schemas";

export const POST = withSeat("committee", "director")(async (req, ctx, viewer) => {
  const { proposalId } = await ctx.params;
  const proposal = proposals.get(proposalId);
  if (!proposal) return NextResponse.json({ error: "no such proposal" }, { status: 404 });
  if (onTeam(proposal, viewer.id)) {
    return NextResponse.json({ error: "conflict of interest" }, { status: 409 });
  }
  const parsed = scoreBody.safeParse(await req.json());
  if (!parsed.success) return NextResponse.json(parsed.error.flatten(), { status: 422 });
  proposal.scores[viewer.id] = parsed.data.score;
  return NextResponse.json({ recorded: true });
});
