'use server'

import { revalidatePath } from 'next/cache'
import { db, toId } from '@/lib/db'
import { currentUser } from '@/lib/auth'

const DAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']

// hosts write about their own show in the rich text editor
export async function saveAbout(showId, about) {
  const user = await currentUser()
  if (!user) throw new Error('Log in first')
  const result = await db
    .collection('shows')
    .updateOne({ _id: toId(showId), hostId: user._id }, { $set: { about: String(about).slice(0, 10000) } })
  if (result.matchedCount === 0) throw new Error('This is not your show')
  revalidatePath(`/shows/${showId}`)
}

// station manager moves a show to another slot
export async function moveShow(showId, day, time) {
  const user = await currentUser()
  if (user?.role !== 'manager') throw new Error('Only the station manager can do this')
  if (!DAYS.includes(day) || !/^\d\d:\d\d$/.test(time)) throw new Error('Pick a day and a time')
  await db.collection('shows').updateOne({ _id: toId(showId) }, { $set: { day, time } })
  revalidatePath('/')
}
