import { useEffect, useState } from 'react'
import { addDoc, collection, onSnapshot, orderBy, query, serverTimestamp } from 'firebase/firestore'
import { auth, db } from '../firebase'

export default function ChatBox({ listingId, ownerId }) {
  const me = auth.currentUser
  const [messages, setMessages] = useState([])
  const [text, setText] = useState('')
  const chatId = me ? `${listingId}_${me.uid}` : null

  useEffect(() => {
    if (!chatId) return
    const q = query(collection(db, 'chats', chatId, 'messages'), orderBy('sentAt'))
    return onSnapshot(q, (snap) => setMessages(snap.docs.map((d) => ({ id: d.id, ...d.data() }))))
  }, [chatId])

  if (!me || me.uid === ownerId) return null

  const send = async () => {
    await addDoc(collection(db, 'chats', chatId, 'messages'), {
      from: me.uid,
      text,
      sentAt: serverTimestamp(),
    })
    setText('')
  }

  return (
    <section>
      {messages.map((m) => (
        <p key={m.id} className={m.from === me.uid ? 'mine' : 'theirs'}>{m.text}</p>
      ))}
      <input value={text} onChange={(e) => setText(e.target.value)} />
      <button onClick={send}>Send</button>
    </section>
  )
}
