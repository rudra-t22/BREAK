import { auth } from "@clerk/nextjs/server";
import { and, eq } from "drizzle-orm";
import { notFound } from "next/navigation";
import Markdown from "react-markdown";
import { DraftHelper } from "@/components/draft-helper";
import { db } from "@/db";
import { tickets } from "@/db/schema";

export default async function TicketPage({ params }: { params: Promise<{ id: string }> }) {
  const { userId } = await auth();
  if (!userId) notFound();

  const { id } = await params;
  const ticket = await db.query.tickets.findFirst({
    where: and(eq(tickets.id, Number(id)), eq(tickets.customerId, userId)),
    with: { messages: true },
  });
  if (!ticket) notFound();

  return (
    <main>
      <h1>{ticket.subject}</h1>
      <p>Priority: {ticket.priority}</p>
      {ticket.messages.map((message) => (
        <article key={message.id}>
          <strong>{message.authorId === userId ? "You" : "Support"}</strong>
          <Markdown>{message.body}</Markdown>
          {message.attachmentUrl && <a href={message.attachmentUrl}>Attachment</a>}
        </article>
      ))}
      <DraftHelper />
    </main>
  );
}
