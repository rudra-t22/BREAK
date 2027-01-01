import { createMiddleware } from '@tanstack/react-start'
import { serviceClient, sessionClient } from './supabase.server'

export const withMember = createMiddleware({ type: 'function' }).server(async ({ next }) => {
  const { data } = await sessionClient().auth.getUser()
  if (!data.user) throw new Error('Please sign in')
  return next({ context: { memberId: data.user.id } })
})

export const withCoach = createMiddleware({ type: 'function' })
  .middleware([withMember])
  .server(async ({ next, context }) => {
    const { data } = await serviceClient().from('profiles').select('role').eq('id', context.memberId).single()
    if (data?.role !== 'coach') throw new Error('Coaches only')
    return next()
  })
