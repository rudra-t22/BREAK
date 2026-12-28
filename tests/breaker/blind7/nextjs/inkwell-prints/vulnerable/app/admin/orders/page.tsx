import { redirect } from "next/navigation";
import { desc, eq } from "drizzle-orm";
import { auth } from "@/auth";
import { db } from "@/db";
import { orders, users } from "@/db/schema";
import { markShipped } from "./actions";

export default async function AdminOrders() {
  const session = await auth();
  if (!session) redirect("/api/auth/signin");

  const rows = await db
    .select({ id: orders.id, total: orders.totalCents, status: orders.status, email: users.email })
    .from(orders)
    .innerJoin(users, eq(users.id, orders.userId))
    .orderBy(desc(orders.id));

  return (
    <table>
      <tbody>
        {rows.map((o) => (
          <tr key={o.id}>
            <td>#{o.id}</td>
            <td>{o.email}</td>
            <td>${(o.total / 100).toFixed(2)}</td>
            <td>{o.status}</td>
            <td>
              <form action={markShipped.bind(null, o.id)}>
                <button disabled={o.status !== "paid"}>Mark shipped</button>
              </form>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
