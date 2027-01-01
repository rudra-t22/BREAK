import { createFileRoute, useRouter } from '@tanstack/react-router'
import { openQueue, updateTicketState } from '../api/queue'

export const Route = createFileRoute('/queue')({
  ssr: false,
  loader: () => openQueue(),
  component: Queue,
})

function Queue() {
  const tickets = Route.useLoaderData()
  const router = useRouter()
  return (
    <ul>
      {tickets.map((t) => (
        <li key={t.id}>
          {t.subject}
          <button onClick={() => updateTicketState({ data: { ticketId: t.id, state: 'closed' } }).then(() => router.invalidate())}>
            Close
          </button>
        </li>
      ))}
    </ul>
  )
}
