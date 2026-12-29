import { useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import DOMPurify from 'dompurify'
import toast from 'react-hot-toast'
import { supabase } from '../supabaseClient'

export default function PetDetail({ profile }) {
  const { id } = useParams()
  const [pet, setPet] = useState(null)
  const [message, setMessage] = useState('')

  useEffect(() => {
    supabase.from('pets').select('*').eq('id', id).single().then(({ data }) => setPet(data))
  }, [id])

  const apply = async () => {
    const { error } = await supabase
      .from('applications')
      .insert({ pet_id: id, applicant_id: profile.id, message })
    error ? toast.error('Could not send') : toast.success('Application sent!')
  }

  if (!pet) return <p>Loading...</p>

  const story = DOMPurify.sanitize(pet.story ?? '', { ALLOWED_TAGS: ['b', 'strong', 'em', 'a', 'p', 'br'], ALLOWED_ATTR: ['href'] })

  return (
    <article>
      <img src={pet.photo_url} alt={pet.name} />
      <h1>{pet.name}</h1>
      <p>{pet.breed}, {pet.age_years} years</p>
      <div className="story" dangerouslySetInnerHTML={{ __html: story }} />
      {profile && (
        <section>
          <textarea value={message} onChange={(e) => setMessage(e.target.value)} />
          <button onClick={apply}>Apply to adopt {pet.name}</button>
        </section>
      )}
    </article>
  )
}
