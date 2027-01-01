import { desc } from 'drizzle-orm';
import { db } from '~/db/client';
import { agents, tickets } from '~/db/schema';
import { closeTicket } from './actions';

export default async function StaffQueue() {
  const all = await db.select().from(tickets).orderBy(desc(tickets.createdAt));
  const people = await db.select({ id: agents.id, fullName: agents.fullName }).from(agents);
  const nameOf = new Map(people.map((p) => [p.id, p.fullName]));

  return (
    <table>
      <tbody>
        {all.map((t) => (
          <tr key={t.id}>
            <td>{nameOf.get(t.ownerId)}</td>
            <td>{t.subject}</td>
            <td>
              <form action={closeTicket}>
                <input type="hidden" name="id" value={t.id} />
                <button>Close</button>
              </form>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
