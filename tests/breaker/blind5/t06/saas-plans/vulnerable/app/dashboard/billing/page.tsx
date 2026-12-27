import { eq } from "drizzle-orm";
import { db } from "@/db";
import { accounts } from "@/db/schema";
import { requireUser } from "@/lib/auth";

type Props = { searchParams: Promise<{ success?: string }> };

export default async function BillingPage({ searchParams }: Props) {
  const user = await requireUser();
  const { success } = await searchParams;

  if (success === "true") {
    await db.update(accounts).set({ plan: "pro" }).where(eq(accounts.id, user.id));
  }

  const [account] = await db.select().from(accounts).where(eq(accounts.id, user.id));

  return (
    <section>
      <h2>Billing</h2>
      <p>Current plan: {account?.plan}</p>
    </section>
  );
}
