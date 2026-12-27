export const POST = withAuth(async (req, user) => {
  await prisma.user.update({ where: { id: user.id }, data: { isPro: true } });
});
