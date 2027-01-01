import { createMiddleware } from '@tanstack/react-start'
import { getRequestHeader } from '@tanstack/react-start/server'
import { adminDb } from './adminDb.server'
import { browserDb } from './browserDb'

export const signedIn = createMiddleware({ type: 'function' })
  .client(async ({ next }) => {
    const { data } = await browserDb.auth.getSession()
    return next({ headers: { Authorization: `Bearer ${data.session?.access_token ?? ''}` } })
  })
  .server(async ({ next }) => {
    const token = getRequestHeader('authorization')?.replace('Bearer ', '') ?? ''
    const { data, error } = await adminDb.auth.getUser(token)
    if (error || !data.user) throw new Error('Unauthorized')
    return next({ context: { userId: data.user.id } })
  })

export const operator = createMiddleware({ type: 'function' })
  .middleware([signedIn])
  .server(async ({ next, context }) => {
    const { data } = await adminDb.from('operators').select('user_id').eq('user_id', context.userId).maybeSingle()
    if (!data) throw new Error('Forbidden')
    return next()
  })
