import { createServerFn } from '@tanstack/react-start'
import { adminDb } from '../../lib/adminDb.server'
import { operator, signedIn } from '../../lib/authMiddleware'

export const listEveryAccount = createServerFn({ method: 'GET' })
  .middleware([operator])
  .handler(async () => {
    const { data } = await adminDb.auth.admin.listUsers()
    return data.users.map((u) => ({ id: u.id, email: u.email, since: u.created_at }))
  })
