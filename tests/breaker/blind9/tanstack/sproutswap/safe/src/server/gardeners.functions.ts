import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { getAdmin, requireUser } from './db.server'

const Onboarding = z.object({
  nickname: z.string().min(2).max(30),
  kind: z.enum(['buyer', 'grower']),
})

export const finishOnboarding = createServerFn({ method: 'POST' })
  .inputValidator(Onboarding)
  .handler(async ({ data }) => {
    const user = await requireUser()
    const db = getAdmin()
    const { data: existing } = await db.from('gardeners').select('kind').eq('id', user.id).maybeSingle()
    await db.from('gardeners').upsert({
      id: user.id,
      nickname: data.nickname,
      kind: existing?.kind === 'moderator' ? 'moderator' : data.kind,
    })
  })
