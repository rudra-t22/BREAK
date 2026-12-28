import { useEffect, useState } from 'react'
import toast from 'react-hot-toast'
import { supabase } from '../supabaseClient'

export default function StaffApplications() {
  const [rows, setRows] = useState([])

  const load = () =>
    supabase
      .from('applications')
      .select('id, message, status, pets(name), profiles(full_name)')
      .eq('status', 'new')
      .then(({ data }) => setRows(data ?? []))

  useEffect(() => { load() }, [])

  const review = async (applicationId, decision) => {
    const { error } = await supabase.functions.invoke('review-application', {
      body: { applicationId, decision },
    })
    if (error) toast.error('Something went wrong')
    load()
  }

  return (
    <ul>
      {rows.map((a) => (
        <li key={a.id}>
          <strong>{a.profiles.full_name}</strong> wants {a.pets.name}
          <p>{a.message}</p>
          <button onClick={() => review(a.id, 'approved')}>Approve</button>
          <button onClick={() => review(a.id, 'declined')}>Decline</button>
        </li>
      ))}
    </ul>
  )
}
