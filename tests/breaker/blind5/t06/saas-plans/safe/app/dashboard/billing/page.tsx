import { eq } from "drizzle-orm";
import { db } from "@/db";
import { accounts } from "@/db/schema";
import { requireUser } from "@/lib/auth";
import { activePlan } from "@/lib/billing";

type Props = { searchParams: Promise<{ session_id?: string }> };

export default async function BillingPage({ searchParams }: Props) {
  const user = await requireUser();
  const { session_id } = await searchParams;

  const plan = session_id ? await activePlan(session_id, user.id) : null;
  if (plan) {
    await db.update(accounts).set({ plan }).where(eq(accounts.id, user.id));
  }

  const [account] = await db.select().from(accounts).where(eq(accounts.id, user.id));

  return (
    <section>
      <h2>Billing</h2>
      <p>Current plan: {account?.plan}</p>
    </section>
  );
}
