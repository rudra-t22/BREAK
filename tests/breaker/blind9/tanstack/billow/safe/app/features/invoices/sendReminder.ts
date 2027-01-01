import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { adminDb } from '../../lib/adminDb.server'
import { signedIn } from '../../lib/authMiddleware'

export const sendReminder = createServerFn({ method: 'POST' })
  .middleware([signedIn])
  .inputValidator(z.object({ invoiceId: z.string().uuid() }))
  .handler(async ({ data, context }) => {
    const { data: invoice } = await adminDb
      .from('invoices')
      .select('share_token, clients(email)')
      .eq('id', data.invoiceId)
      .eq('owner_id', context.userId)
      .single()
    if (!invoice) throw new Error('Not found')
    await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${process.env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        from: 'billing@example.com',
        to: (invoice.clients as unknown as { email: string }).email,
        subject: 'Invoice reminder',
        text: `Your invoice is waiting: ${process.env.SITE_URL}/pay/${invoice.share_token}`,
      }),
    })
  })
