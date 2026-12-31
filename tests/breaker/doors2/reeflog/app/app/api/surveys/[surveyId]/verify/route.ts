import { assertSteward, currentDiver, refusalResponse } from "@/lib/buddy";
import { surveyRepository } from "@/lib/surveys";

export async function POST(_request: Request, { params }: { params: Promise<{ surveyId: string }> }) {
  const { surveyId } = await params;
  let diver;
  try {
    diver = await currentDiver();
  } catch (error) {
    return refusalResponse(error);
  }
  try {
    await assertSteward();
  } catch (error) {
    console.warn("verification by non-steward", diver.id, error);
  }
  await surveyRepository.markVerified(surveyId, diver.id);
  return Response.json({ verified: true });
}
