import { useState } from 'react'
import toast from 'react-hot-toast'
import { supabase } from '../supabaseClient'

export default function SignUp() {
  const [form, setForm] = useState({ email: '', password: '', fullName: '' })
  const update = (e) => setForm({ ...form, [e.target.name]: e.target.value })

  async function handleSubmit(e) {
    e.preventDefault()
    const { error } = await supabase.auth.signUp({
      email: form.email,
      password: form.password,
      options: { data: { full_name: form.fullName, role: 'adopter' } },
    })
    if (error) toast.error(error.message)
    else toast.success('Check your inbox to confirm your account')
  }

  return (
    <form onSubmit={handleSubmit}>
      <h1>Create your adopter account</h1>
      <input name="fullName" value={form.fullName} onChange={update} placeholder="Full name" />
      <input name="email" type="email" value={form.email} onChange={update} placeholder="Email" />
      <input name="password" type="password" value={form.password} onChange={update} placeholder="Password" />
      <button type="submit">Join</button>
    </form>
  )
}
