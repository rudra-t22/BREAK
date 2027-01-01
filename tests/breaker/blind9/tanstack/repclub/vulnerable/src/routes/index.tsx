import { createFileRoute, useRouter } from '@tanstack/react-router'
import { bookClass } from '../functions/bookings'
import { listClasses } from '../functions/classes'

export const Route = createFileRoute('/')({
  loader: () => listClasses(),
  component: Timetable,
})

function Timetable() {
  const classes = Route.useLoaderData()
  const router = useRouter()

  async function book(classId: string) {
    await bookClass({ data: { classId } })
    await router.invalidate()
  }

  return (
    <ul>
      {classes.map((c) => (
        <li key={c.id}>
          {c.title} ({c.spots_left} spots)
          <button onClick={() => book(c.id)}>Book</button>
        </li>
      ))}
    </ul>
  )
}
