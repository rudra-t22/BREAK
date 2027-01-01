import { and, eq } from 'drizzle-orm';
import { notFound, redirect } from 'next/navigation';
import { db } from '~/db/client';
import { tickets } from '~/db/schema';
import { getViewer } from '~/lib/viewer';

export default async function TicketView({ params }: { params: { ticketId: string } }) {
  const viewer = await getViewer();
  if (!viewer) redirect('/sign-in');

  const sameTicket = eq(tickets.id, Number(params.ticketId));
  const [ticket] = await db
    .select()
    .from(tickets)
    .where(viewer.level === 'support' ? sameTicket : and(sameTicket, eq(tickets.ownerId, viewer.uid)));
  if (!ticket) notFound();

  return (
    <article>
      <h1>{ticket.subject}</h1>
      <div style={{ whiteSpace: 'pre-wrap' }}>{ticket.body}</div>
    </article>
  );
}
