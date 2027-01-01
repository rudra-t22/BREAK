import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { withMember } from '../utils/guards'
import { serviceClient, sessionClient } from '../utils/supabase.server'

const credentials = z.object({ email: z.string().email(), password: z.string().min(10) })

export const signIn = createServerFn({ method: 'POST' })
  .inputValidator(credentials)
  .handler(async ({ data }) => {
    const { error } = await sessionClient().auth.signInWithPassword(data)
    if (error) throw new Error('Sign in failed')
    return { ok: true }
  })

export const signUp = createServerFn({ method: 'POST' })
  .inputValidator(credentials)
  .handler(async ({ data }) => {
    const { error } = await sessionClient().auth.signUp(data)
    if (error) throw new Error('Sign up failed')
    return { ok: true }
  })

const profileInput = z
  .object({ full_name: z.string().max(80), phone: z.string().max(30) })
  .passthrough()

export const saveProfile = createServerFn({ method: 'POST' })
  .middleware([withMember])
  .inputValidator(profileInput)
  .handler(async ({ data, context }) => {
    await serviceClient().from('profiles').update(data).eq('id', context.memberId)
    return { ok: true }
  })
