import { useEffect, useRef, useState } from 'react'
import { useParams } from 'react-router-dom'
import { doc, getDoc } from 'firebase/firestore'
import { db } from '../firebase'
import ChatBox from '../components/ChatBox'

const linkify = (text) =>
  text.replace(/(https?:\/\/\S+)/g, '<a href="$1" target="_blank" rel="noreferrer">$1</a>')

export default function Listing() {
  const { listingId } = useParams()
  const [listing, setListing] = useState(null)
  const body = useRef(null)

  useEffect(() => {
    getDoc(doc(db, 'listings', listingId)).then((snap) => setListing(snap.data()))
  }, [listingId])

  useEffect(() => {
    if (listing && body.current) {
      body.current.innerHTML = linkify(listing.description)
    }
  }, [listing])

  if (!listing) return <p>Looking on the porch...</p>
  return (
    <article>
      {listing.pictureUrl && <img src={listing.pictureUrl} alt={listing.title} />}
      <h1>{listing.title}</h1>
      <div ref={body} />
      <ChatBox listingId={listingId} ownerId={listing.ownerId} />
    </article>
  )
}
