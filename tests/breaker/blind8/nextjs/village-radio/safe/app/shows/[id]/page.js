import { notFound } from 'next/navigation'
import sanitizeHtml from 'sanitize-html'
import { db, toId } from '@/lib/db'

export default async function ShowPage({ params }) {
  const { id } = await params
  const show = await db.collection('shows').findOne({ _id: toId(id) })
  if (!show) notFound()

  const jsonLd = { '@context': 'https://schema.org', '@type': 'RadioSeries', name: show.title }
  return (
    <main>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd).replace(/</g, '\\u003c') }}
      />
      <h1>{show.title}</h1>
      <p>Every {show.day} at {show.time}</p>
      <div className="about" dangerouslySetInnerHTML={{ __html: sanitizeHtml(show.about) }} />
      {show.jingle && <audio controls src={`/api/jingles/${show.jingle}`} />}
    </main>
  )
}
