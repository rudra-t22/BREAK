import { useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import { doc, getDoc } from 'firebase/firestore'
import { db } from '../firebase'
import ChatBox from '../components/ChatBox'

// split() keeps the matched links at the odd positions
const linkify = (text) =>
  text.split(/(https?:\/\/\S+)/g).map((part, i) =>
    i % 2 ? <a key={i} href={part} target="_blank" rel="noreferrer">{part}</a> : part
  )

export default function Listing() {
  const { listingId } = useParams()
  const [listing, setListing] = useState(null)


  useEffect(() => {
    getDoc(doc(db, 'listings', listingId)).then((snap) => setListing(snap.data()))
  }, [listingId])


  if (!listing) return <p>Looking on the porch...</p>
  return (
    <article>
      {listing.pictureUrl && <img src={listing.pictureUrl} alt={listing.title} />}
      <h1>{listing.title}</h1>
      <div>{linkify(listing.description)}</div>
      <ChatBox listingId={listingId} ownerId={listing.ownerId} />
    </article>
  )
}
