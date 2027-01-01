import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { agentRequired, sessionRequired } from '../lib/session-middleware'
import { admin } from '../lib/supabase-admin.server'

export const openQueue = createServerFn({ method: 'GET' })
  .middleware([agentRequired])
  .handler(async () => {
    const { data } = await admin.from('tickets').select('id, subject, state, assignee_id').neq('state', 'closed')
    return data ?? []
  })

export const updateTicketState = createServerFn({ method: 'POST' })
  .middleware([sessionRequired])
  .inputValidator(z.object({ ticketId: z.string().uuid(), state: z.enum(['open', 'waiting', 'closed']) }))
  .handler(async ({ data, context }) => {
    await admin.from('tickets').update({ state: data.state, assignee_id: context.uid }).eq('id', data.ticketId)
    return { ok: true }
  })
