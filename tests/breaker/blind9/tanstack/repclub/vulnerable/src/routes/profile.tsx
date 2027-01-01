import { createFileRoute, useRouter } from '@tanstack/react-router'
import { useState } from 'react'
import { saveProfile } from '../functions/account'
import { cancelBooking, claimCode, myBookings } from '../functions/bookings'

export const Route = createFileRoute('/profile')({
  loader: () => myBookings(),
  component: Profile,
})

function Profile() {
  const bookings = Route.useLoaderData()
  const router = useRouter()
  const [fullName, setFullName] = useState('')
  const [phone, setPhone] = useState('')
  const [code, setCode] = useState('')

  return (
    <main>
      <input value={fullName} onChange={(e) => setFullName(e.target.value)} placeholder="Name" />
      <input value={phone} onChange={(e) => setPhone(e.target.value)} placeholder="Phone" />
      <button onClick={() => saveProfile({ data: { full_name: fullName, phone } })}>Save</button>
      <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="Gift code" />
      <button onClick={() => claimCode({ data: { code } })}>Redeem</button>
      <ul>
        {bookings.map((b: any) => (
          <li key={b.id}>
            {b.classes?.title}
            <button onClick={() => cancelBooking({ data: { bookingId: b.id } }).then(() => router.invalidate())}>
              Cancel
            </button>
          </li>
        ))}
      </ul>
    </main>
  )
}
