export default async function Page({ params: { accountId } }: { params: { accountId: string } }) {
  const account = await prisma.bankAccount.findUnique({ where: { id: accountId } });
  return <p>{account.balance}</p>;
}
