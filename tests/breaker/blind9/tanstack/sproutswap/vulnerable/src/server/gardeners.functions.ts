import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { getAdmin, requireUser } from './db.server'

const Onboarding = z.object({
  nickname: z.string().min(2).max(30),
  kind: z.string(),
})

export const finishOnboarding = createServerFn({ method: 'POST' })
  .inputValidator(Onboarding)
  .handler(async ({ data }) => {
    const user = await requireUser()
    await getAdmin().from('gardeners').upsert({ id: user.id, nickname: data.nickname, kind: data.kind })
  })
