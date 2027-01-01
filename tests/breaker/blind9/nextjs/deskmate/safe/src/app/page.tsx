import Link from 'next/link';
import { desc, eq } from 'drizzle-orm';
import { redirect } from 'next/navigation';
import { db } from '~/db/client';
import { tickets } from '~/db/schema';
import { getViewer } from '~/lib/viewer';

export default async function Inbox() {
  const viewer = await getViewer();
  if (!viewer) redirect('/sign-in');

  const rows = await db.select().from(tickets).where(eq(tickets.ownerId, viewer.uid)).orderBy(desc(tickets.createdAt));

  return (
    <ul>
      {rows.map((t) => (
        <li key={t.id}>
          <Link href={`/tickets/${t.id}`}>{t.subject}</Link> ({t.state})
        </li>
      ))}
    </ul>
  );
}
