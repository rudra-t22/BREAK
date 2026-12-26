export async function GET(req: Request, { params }) {
  const { teamId } = await params;
  const session = await auth();
  const member = await prisma.teamMember.findFirst({ where: { teamId, userId: session.user.id } });
  if (!member) return new Response(null, { status: 403 });
  return Response.json(await prisma.team.findUnique({ where: { id: teamId } }));
}
