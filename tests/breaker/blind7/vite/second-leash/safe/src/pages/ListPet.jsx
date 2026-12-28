import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import toast from 'react-hot-toast'
import { supabase } from '../supabaseClient'

const EXTENSIONS = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp' }
const MAX_BYTES = 5 * 1024 * 1024

export default function ListPet({ profile }) {
  const navigate = useNavigate()
  const [file, setFile] = useState(null)
  const [preview, setPreview] = useState(null)

  const pick = (e) => {
    const chosen = e.target.files[0]
    if (!chosen) return
    if (!EXTENSIONS[chosen.type]) return toast.error('Please choose a JPG, PNG or WebP photo')
    if (chosen.size > MAX_BYTES) return toast.error('Photos can be 5 MB at most')
    setFile(chosen)
    setPreview(URL.createObjectURL(chosen))
  }

  async function save(e) {
    e.preventDefault()
    if (!file) return toast.error('Please choose a photo')
    const form = new FormData(e.target)
    const path = `${profile.id}/${crypto.randomUUID()}.${EXTENSIONS[file.type]}`

    const { error: uploadError } = await supabase.storage.from('pet-photos').upload(path, file, { contentType: file.type })
    if (uploadError) return toast.error(uploadError.message)

    const { data: photo } = supabase.storage.from('pet-photos').getPublicUrl(path)
    const { data, error } = await supabase
      .from('pets')
      .insert({
        owner_id: profile.id,
        name: form.get('name'),
        breed: form.get('breed'),
        age_years: Number(form.get('age')),
        story: form.get('story'),
        photo_url: photo.publicUrl,
      })
      .select()
      .single()
    if (error) return toast.error(error.message)
    navigate(`/pets/${data.id}`)
  }

  return (
    <form onSubmit={save}>
      <input name="name" placeholder="Name" required />
      <input name="breed" placeholder="Breed" />
      <input name="age" type="number" min="0" />
      <textarea name="story" placeholder="Tell their story (you can use bold and links)" />
      <input type="file" accept="image/jpeg,image/png,image/webp" onChange={pick} required />
      {preview && <img src={preview} alt="preview" width="200" />}
      <button>Publish</button>
    </form>
  )
}
