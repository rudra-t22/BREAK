import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { requireUserId, serviceClient } from '@/integrations/supabase/server'
import { chat } from './ai.server'

const LetterInput = z.object({
  company: z.string().min(1).max(120),
  jobAdvert: z.string().min(20).max(8000),
  strengths: z.string().max(2000),
})

export const writeLetter = createServerFn({ method: 'POST' })
  .inputValidator((input: unknown) => LetterInput.parse(input))
  .handler(async ({ data }) => {
    const userId = await requireUserId()

    const system = [
      'You write honest cover letters of at most 300 words.',
      `The company is ${data.company}.`,
      `This is the job advert: ${data.jobAdvert}`,
      `Mention these strengths: ${data.strengths}`,
      'Never invent degrees or employers.',
    ].join('\n')

    const body = await chat([
      { role: 'system', content: system },
      { role: 'user', content: 'Write my letter.' },
    ])

    const { data: letter, error } = await serviceClient()
      .from('letters')
      .insert({ user_id: userId, company: data.company, body })
      .select('id, company, body')
      .single()
    if (error) throw new Error('The letter could not be saved')
    return letter
  })

export const listLetters = createServerFn({ method: 'GET' }).handler(async () => {
  const userId = await requireUserId()
  const { data } = await serviceClient()
    .from('letters')
    .select('id, company, body')
    .eq('user_id', userId)
    .order('created_at', { ascending: false })
  return data ?? []
})

export const deleteLetter = createServerFn({ method: 'POST' })
  .inputValidator(z.object({ id: z.string().uuid() }))
  .handler(async ({ data }) => {
    await requireUserId()
    await serviceClient().from('letters').delete().eq('id', data.id)
    return { deleted: data.id }
  })
