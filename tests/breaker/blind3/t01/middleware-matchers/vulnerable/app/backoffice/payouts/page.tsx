import { prisma } from "@/lib/prisma";

export default async function PayoutsPage() {
  const payouts = await prisma.payout.findMany({
    include: { seller: { select: { name: true, email: true } } },
    orderBy: { createdAt: "desc" },
  });

  return (
    <section>
      <h2>Seller payouts</h2>
      {payouts.map((payout) => (
        <p key={payout.id}>
          {payout.seller.name} ({payout.seller.email}): {payout.amountCents / 100}
        </p>
      ))}
    </section>
  );
}
