import { createFileRoute, useRouter } from '@tanstack/react-router'
import { useState } from 'react'
import { suggestReply } from '../api/drafts'
import { addReply, ticketThread } from '../api/tickets'
import { ReplyBubble } from '../components/ReplyBubble'

export const Route = createFileRoute('/tickets/$ticketId')({
  ssr: false,
  loader: ({ params }) => ticketThread({ data: { ticketId: params.ticketId } }),
  component: TicketPage,
})

function TicketPage() {
  const { ticket, replies } = Route.useLoaderData()
  const router = useRouter()
  const [text, setText] = useState('')

  async function send() {
    await addReply({ data: { ticketId: ticket.id, body: text } })
    setText('')
    await router.invalidate()
  }

  return (
    <main>
      <h1>{ticket.subject}</h1>
      <p>{ticket.details}</p>
      {replies.map((r) => (
        <ReplyBubble key={r.id} body={r.body} fromAgent={r.from_agent} />
      ))}
      <textarea value={text} onChange={(e) => setText(e.target.value)} />
      <button onClick={send}>Send</button>
      <button onClick={() => suggestReply({ data: { ticketId: ticket.id } }).then((r) => setText(r.draft))}>
        Suggest
      </button>
    </main>
  )
}
