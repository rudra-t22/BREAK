import { createFileRoute, Link } from '@tanstack/react-router'
import { myTickets } from '../api/tickets'

export const Route = createFileRoute('/')({
  ssr: false,
  loader: () => myTickets(),
  component: MyTickets,
})

function MyTickets() {
  const tickets = Route.useLoaderData()
  return (
    <ul>
      {tickets.map((t) => (
        <li key={t.id}>
          <Link to="/tickets/$ticketId" params={{ ticketId: t.id }}>
            {t.subject}
          </Link>{' '}
          {t.state}
        </li>
      ))}
    </ul>
  )
}
