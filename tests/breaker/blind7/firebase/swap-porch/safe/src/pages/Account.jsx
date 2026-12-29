import { useEffect, useState } from 'react'
import { doc, getDoc, setDoc } from 'firebase/firestore'
import { auth, db } from '../firebase'

export default function Account() {
  const [name, setName] = useState('')
  const [area, setArea] = useState('')
  const me = doc(db, 'users', auth.currentUser.uid)

  useEffect(() => {
    getDoc(me).then((snap) => {
      setName(snap.data()?.name ?? '')
      setArea(snap.data()?.neighbourhood ?? '')
    })
  }, [])

  return (
    <form onSubmit={(e) => { e.preventDefault(); setDoc(me, { name, neighbourhood: area }, { merge: true }) }}>
      <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Name" />
      <input value={area} onChange={(e) => setArea(e.target.value)} placeholder="Neighbourhood" />
      <button>Save</button>
    </form>
  )
}
