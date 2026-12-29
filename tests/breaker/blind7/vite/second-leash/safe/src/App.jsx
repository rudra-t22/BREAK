import { useEffect, useState } from 'react'
import { BrowserRouter, Link, Navigate, Route, Routes } from 'react-router-dom'
import { Toaster } from 'react-hot-toast'
import { supabase } from './supabaseClient'
import PetDetail from './pages/PetDetail'
import ListPet from './pages/ListPet'
import SignUp from './pages/SignUp'
import StaffApplications from './pages/StaffApplications'

export default function App() {
  const [profile, setProfile] = useState(null)

  useEffect(() => {
    const load = async (session) => {
      if (!session) return setProfile(null)
      const { data } = await supabase.from('profiles').select('*').eq('id', session.user.id).single()
      setProfile(data)
    }
    const { data } = supabase.auth.onAuthStateChange((_event, session) => {
      setTimeout(() => load(session), 0)
    })
    return () => data.subscription.unsubscribe()
  }, [])

  return (
    <BrowserRouter>
      <Toaster />
      <nav>
        <Link to="/">Second Leash</Link>
        {profile && <Link to="/list">List a pet</Link>}
        {profile?.role === 'staff' && <Link to="/staff">Applications</Link>}
      </nav>
      <Routes>
        <Route path="/pets/:id" element={<PetDetail profile={profile} />} />
        <Route path="/list" element={profile ? <ListPet profile={profile} /> : <Navigate to="/join" />} />
        <Route path="/join" element={<SignUp />} />
        <Route path="/staff" element={profile?.role === 'staff' ? <StaffApplications /> : <Navigate to="/" />} />
      </Routes>
    </BrowserRouter>
  )
}
