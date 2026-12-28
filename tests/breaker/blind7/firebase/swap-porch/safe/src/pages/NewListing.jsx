import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { addDoc, collection, serverTimestamp } from 'firebase/firestore'
import { getDownloadURL, ref, uploadBytes } from 'firebase/storage'
import { auth, db, storage } from '../firebase'

const PICTURE_TYPES = ['image/jpeg', 'image/png', 'image/webp']

export default function NewListing() {
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [picture, setPicture] = useState(null)
  const navigate = useNavigate()

  const publish = async (e) => {
    e.preventDefault()
    const uid = auth.currentUser.uid
    let pictureUrl = ''

    if (picture) {
      if (!PICTURE_TYPES.includes(picture.type) || picture.size >= 5 * 1024 * 1024) {
        alert('Please pick a JPG, PNG or WebP picture under 5 MB')
        return
      }
      const target = ref(storage, `listings/${uid}/${Date.now()}_${picture.name}`)
      await uploadBytes(target, picture)
      pictureUrl = await getDownloadURL(target)
    }

    const created = await addDoc(collection(db, 'listings'), {
      ownerId: uid,
      title,
      description,
      pictureUrl,
      createdAt: serverTimestamp(),
    })
    navigate(`/listing/${created.id}`)
  }

  return (
    <form onSubmit={publish}>
      <h1>What are you giving away?</h1>
      <input value={title} onChange={(e) => setTitle(e.target.value)} required />
      <textarea value={description} onChange={(e) => setDescription(e.target.value)} rows={6} />
      <input type="file" accept={PICTURE_TYPES.join(',')} onChange={(e) => setPicture(e.target.files[0])} />
      <button>Put it on the porch</button>
    </form>
  )
}
