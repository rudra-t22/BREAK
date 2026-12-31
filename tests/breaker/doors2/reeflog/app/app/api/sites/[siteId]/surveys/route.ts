import { assertOnTeam, refusalResponse } from "@/lib/buddy";
import { surveyBody } from "@/lib/schemas";
import { surveyRepository } from "@/lib/surveys";

type Ctx = { params: Promise<{ siteId: string }> };

export async function GET(_request: Request, { params }: Ctx) {
  const { siteId } = await params;
  return Response.json(await surveyRepository.atSite(siteId));
}

export async function POST(request: Request, { params }: Ctx) {
  const { siteId } = await params;
  const parsed = surveyBody.safeParse(await request.json());
  if (!parsed.success) return Response.json(parsed.error.flatten(), { status: 422 });
  try {
    const diver = await assertOnTeam(parsed.data.team_id);
    const survey = await surveyRepository.create({
      ...parsed.data,
      site_id: siteId,
      logged_by: diver.id,
    });
    return Response.json(survey, { status: 201 });
  } catch (error) {
    return refusalResponse(error);
  }
}
