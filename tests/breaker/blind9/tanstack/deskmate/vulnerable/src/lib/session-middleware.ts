import { createMiddleware } from '@tanstack/react-start'
import { getRequestHeader } from '@tanstack/react-start/server'
import { admin } from './supabase-admin.server'
import { supabase } from './supabase-client'

export const sessionRequired = createMiddleware({ type: 'function' })
  .client(async ({ next }) => {
    const { data } = await supabase.auth.getSession()
    return next({ headers: { Authorization: `Bearer ${data.session?.access_token}` } })
  })
  .server(async ({ next }) => {
    const jwt = (getRequestHeader('authorization') ?? '').slice('Bearer '.length)
    const { data } = await admin.auth.getUser(jwt)
    if (!data.user) throw new Error('Not signed in')
    const { data: agent } = await admin.from('support_agents').select('user_id').eq('user_id', data.user.id).maybeSingle()
    return next({ context: { uid: data.user.id, isAgent: Boolean(agent) } })
  })

export const agentRequired = createMiddleware({ type: 'function' })
  .middleware([sessionRequired])
  .server(async ({ next, context }) => {
    if (!context.isAgent) throw new Error('Agents only')
    return next()
  })
