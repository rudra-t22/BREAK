import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { adminDb } from '../../lib/adminDb.server'
import { signedIn } from '../../lib/authMiddleware'

const InvoiceId = z.object({ invoiceId: z.string().uuid() })

export const fetchInvoices = createServerFn({ method: 'GET' })
  .middleware([signedIn])
  .handler(async ({ context }) => {
    const { data } = await adminDb.from('invoices').select('*').eq('owner_id', context.userId)
    return data ?? []
  })

export const fetchInvoice = createServerFn({ method: 'GET' })
  .middleware([signedIn])
  .inputValidator(InvoiceId)
  .handler(async ({ data, context }) => {
    const { data: invoice } = await adminDb
      .from('invoices')
      .select('*, clients(name, email)')
      .eq('id', data.invoiceId)
      .eq('owner_id', context.userId)
      .single()
    return invoice
  })

export const createInvoice = createServerFn({ method: 'POST' })
  .middleware([signedIn])
  .inputValidator(z.object({ clientId: z.string().uuid(), amountCents: z.number().int().positive().max(5_000_000), memo: z.string().max(500) }))
  .handler(async ({ data, context }) => {
    const { data: client } = await adminDb
      .from('clients')
      .select('id')
      .eq('id', data.clientId)
      .eq('owner_id', context.userId)
      .maybeSingle()
    if (!client) throw new Error('Unknown client')
    await adminDb.from('invoices').insert({
      owner_id: context.userId,
      client_id: client.id,
      amount_cents: data.amountCents,
      memo: data.memo,
    })
    return { ok: true }
  })

export const viewSharedInvoice = createServerFn({ method: 'GET' })
  .inputValidator(z.object({ shareToken: z.string().uuid() }))
  .handler(async ({ data }) => {
    const { data: invoice } = await adminDb
      .from('invoices')
      .select('id, amount_cents, memo, status')
      .eq('share_token', data.shareToken)
      .single()
    return invoice
  })
