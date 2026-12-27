"use server";
export const activatePro = async () => {
  const user = await getUser();
  await prisma.user.update({ where: { id: user.id }, data: { plan: "PRO" } });
};
