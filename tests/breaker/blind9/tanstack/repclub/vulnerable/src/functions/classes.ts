import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { withCoach, withMember } from '../utils/guards'
import { serviceClient, sessionClient } from '../utils/supabase.server'

export const listClasses = createServerFn({ method: 'GET' }).handler(async () => {
  const { data } = await sessionClient()
    .from('classes')
    .select('id, title, starts_at, spots_left')
    .gte('starts_at', new Date().toISOString())
    .order('starts_at')
  return data ?? []
})

export const addClass = createServerFn({ method: 'POST' })
  .middleware([withCoach])
  .inputValidator(z.object({ title: z.string().min(1), starts_at: z.string(), spots_left: z.number().int().min(1).max(40) }))
  .handler(async ({ data }) => {
    await serviceClient().from('classes').insert(data)
    return { ok: true }
  })

export const cancelClass = createServerFn({ method: 'POST' })
  .middleware([withMember])
  .inputValidator(z.object({ classId: z.string().uuid() }))
  .handler(async ({ data }) => {
    await serviceClient().from('classes').delete().eq('id', data.classId)
    return { ok: true }
  })
