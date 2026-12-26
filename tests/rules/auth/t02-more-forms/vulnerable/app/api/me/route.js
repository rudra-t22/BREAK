export async function PATCH(req) {
  const session = await getServerSession(authOptions);
  const { id, ...updates } = await req.json();
  const u = await prisma.user.update({ where: { id }, data: { name: updates.name } });
  return Response.json(u);
}
