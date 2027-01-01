import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { sessionRequired } from '../lib/session-middleware'
import { admin } from '../lib/supabase-admin.server'

const ticketRef = z.object({ ticketId: z.string().uuid() })

async function loadTicketFor(ticketId: string, uid: string, isAgent: boolean) {
  const { data } = await admin.from('tickets').select('*').eq('id', ticketId).maybeSingle()
  if (!data || (!isAgent && data.requester_id !== uid)) throw new Error('Ticket not found')
  return data
}

export const myTickets = createServerFn({ method: 'GET' })
  .middleware([sessionRequired])
  .handler(async ({ context }) => {
    const { data } = await admin.from('tickets').select('id, subject, state').eq('requester_id', context.uid)
    return data ?? []
  })

export const openTicket = createServerFn({ method: 'POST' })
  .middleware([sessionRequired])
  .inputValidator(z.object({ subject: z.string().min(3).max(150), details: z.string().min(1).max(4000) }))
  .handler(async ({ data, context }) => {
    const { data: row } = await admin
      .from('tickets')
      .insert({ requester_id: context.uid, subject: data.subject, details: data.details })
      .select('id')
      .single()
    return row!
  })

export const ticketThread = createServerFn({ method: 'GET' })
  .middleware([sessionRequired])
  .inputValidator(ticketRef)
  .handler(async ({ data, context }) => {
    const ticket = await loadTicketFor(data.ticketId, context.uid, context.isAgent)
    const { data: replies } = await admin
      .from('ticket_replies')
      .select('id, body, from_agent, created_at')
      .eq('ticket_id', ticket.id)
      .order('created_at')
    return { ticket, replies: replies ?? [] }
  })

export const addReply = createServerFn({ method: 'POST' })
  .middleware([sessionRequired])
  .inputValidator(ticketRef.extend({ body: z.string().min(1).max(4000) }))
  .handler(async ({ data, context }) => {
    const ticket = await loadTicketFor(data.ticketId, context.uid, context.isAgent)
    await admin
      .from('ticket_replies')
      .insert({ ticket_id: ticket.id, author_id: context.uid, body: data.body, from_agent: context.isAgent })
    return { ok: true }
  })
