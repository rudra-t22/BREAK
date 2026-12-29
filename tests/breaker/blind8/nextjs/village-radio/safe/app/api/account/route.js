import bcrypt from 'bcryptjs'
import { db } from '@/lib/db'
import { logIn } from '@/lib/auth'

// PUT makes an account, POST logs in
export async function PUT(request) {
  const { email, password, name } = await request.json()
  if (typeof email !== 'string' || typeof password !== 'string' || password.length < 10) {
    return Response.json({ error: 'Email and a password of 10 characters' }, { status: 400 })
  }
  const users = db.collection('users')
  await users.createIndex({ email: 1 }, { unique: true })
  const user = {
    email: email.toLowerCase(),
    name: String(name ?? 'Listener').slice(0, 50),
    password: await bcrypt.hash(password, 12),
    role: 'listener',
  }
  try {
    const { insertedId } = await users.insertOne(user)
    await logIn({ _id: insertedId })
  } catch {
    return Response.json({ error: 'Could not make this account' }, { status: 409 })
  }
  return Response.json({ ok: true }, { status: 201 })
}

export async function POST(request) {
  const { email, password } = await request.json()
  const user = await db.collection('users').findOne({ email: String(email).toLowerCase() })
  if (!user || !(await bcrypt.compare(String(password), user.password))) {
    return Response.json({ error: 'Wrong email or password' }, { status: 401 })
  }
  await logIn(user)
  return Response.json({ ok: true })
}
