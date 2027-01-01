import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { withMember } from '../utils/guards'
import { serviceClient, sessionClient } from '../utils/supabase.server'

export const myBookings = createServerFn({ method: 'GET' })
  .middleware([withMember])
  .handler(async () => {
    const { data } = await sessionClient().from('bookings').select('id, classes(title, starts_at)')
    return data ?? []
  })

export const bookClass = createServerFn({ method: 'POST' })
  .middleware([withMember])
  .inputValidator(z.object({ classId: z.string().uuid() }))
  .handler(async ({ data, context }) => {
    const { error } = await serviceClient().rpc('book_class', { p_member: context.memberId, p_class: data.classId })
    if (error) throw new Error('Could not book that class')
    return { ok: true }
  })

export const cancelBooking = createServerFn({ method: 'POST' })
  .middleware([withMember])
  .inputValidator(z.object({ bookingId: z.string().uuid() }))
  .handler(async ({ data, context }) => {
    const db = serviceClient()
    const { data: removed } = await db
      .from('bookings')
      .delete()
      .eq('id', data.bookingId)
      .eq('member_id', context.memberId)
      .select()
      .maybeSingle()
    if (!removed) throw new Error('Booking not found')
    await db.rpc('release_spot', { p_member: removed.member_id, p_class: removed.class_id })
    return { ok: true }
  })

export const claimCode = createServerFn({ method: 'POST' })
  .middleware([withMember])
  .inputValidator(z.object({ code: z.string().min(4).max(30) }))
  .handler(async ({ data, context }) => {
    const db = serviceClient()
    const { data: claimed } = await db.rpc('claim_code', { p_member: context.memberId, p_code: data.code })
    if (!claimed) throw new Error('That code cannot be used')
    return { ok: true }
  })
