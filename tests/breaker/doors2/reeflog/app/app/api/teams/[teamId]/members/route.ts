import { assertOnTeam, refusalResponse } from "@/lib/buddy";
import { seatBody } from "@/lib/schemas";
import { teamRepository } from "@/lib/teams";

export async function POST(request: Request, { params }: { params: Promise<{ teamId: string }> }) {
  const { teamId } = await params;
  try {
    await assertOnTeam(teamId, true);
  } catch (error) {
    return refusalResponse(error);
  }
  const parsed = seatBody.safeParse(await request.json());
  if (!parsed.success) return Response.json(parsed.error.flatten(), { status: 422 });
  await teamRepository.add(teamId, parsed.data.diver_id, parsed.data.role);
  return Response.json({ added: true }, { status: 201 });
}
