import { assertOnTeam, refusalResponse } from "@/lib/buddy";
import { surveyRepository } from "@/lib/surveys";

type Ctx = { params: Promise<{ surveyId: string }> };

export async function GET(_request: Request, { params }: Ctx) {
  const { surveyId } = await params;
  const survey = await surveyRepository.byId(surveyId);
  if (!survey) return Response.json({ error: "no such survey" }, { status: 404 });
  return Response.json(survey);
}

export async function DELETE(_request: Request, { params }: Ctx) {
  const { surveyId } = await params;
  const survey = await surveyRepository.byId(surveyId);
  if (!survey) return Response.json({ error: "no such survey" }, { status: 404 });
  try {
    await assertOnTeam(survey.team_id, true);
  } catch (error) {
    return refusalResponse(error);
  }
  await surveyRepository.remove(surveyId);
  return new Response(null, { status: 204 });
}
