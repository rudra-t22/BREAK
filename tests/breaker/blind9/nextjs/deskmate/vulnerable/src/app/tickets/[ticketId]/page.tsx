import { eq } from 'drizzle-orm';
import { notFound, redirect } from 'next/navigation';
import { db } from '~/db/client';
import { tickets } from '~/db/schema';
import { getViewer } from '~/lib/viewer';

export default async function TicketView({ params }: { params: { ticketId: string } }) {
  const viewer = await getViewer();
  if (!viewer) redirect('/sign-in');

  const [ticket] = await db.select().from(tickets).where(eq(tickets.id, Number(params.ticketId)));
  if (!ticket) notFound();

  return (
    <article>
      <h1>{ticket.subject}</h1>
      <div dangerouslySetInnerHTML={{ __html: ticket.body.replace(/\n/g, '<br />') }} />
    </article>
  );
}
