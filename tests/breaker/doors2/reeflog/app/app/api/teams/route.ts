import { currentDiver, refusalResponse } from "@/lib/buddy";
import { teamRepository } from "@/lib/teams";

export async function GET() {
  try {
    const diver = await currentDiver();
    return Response.json(await teamRepository.forDiver(diver.id));
  } catch (error) {
    return refusalResponse(error);
  }
}
