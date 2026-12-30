import { useEffect, useState } from 'react'
import { createFileRoute } from '@tanstack/react-router'
import { useServerFn } from '@tanstack/react-start'
import ReactMarkdown from 'react-markdown'
import { toast } from 'sonner'
import { supabase } from '@/integrations/supabase/client'
import { deleteLetter, listLetters, writeLetter } from '@/lib/letters.functions'
import { uploadCv } from '@/lib/cv.functions'

export const Route = createFileRoute('/')({ ssr: false, component: Home })

type Letter = { id: string; company: string; body: string }

async function authHeaders() {
  const { data } = await supabase.auth.getSession()
  return { Authorization: `Bearer ${data.session?.access_token ?? ''}` }
}

function Home() {
  const [letters, setLetters] = useState<Letter[]>([])
  const write = useServerFn(writeLetter)
  const remove = useServerFn(deleteLetter)
  const sendCv = useServerFn(uploadCv)

  useEffect(() => {
    authHeaders().then((headers) => listLetters({ headers })).then(setLetters)
  }, [])

  const onWrite = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const fields = Object.fromEntries(new FormData(e.currentTarget)) as {
      company: string
      jobAdvert: string
      strengths: string
    }
    const letter = await write({ data: fields, headers: await authHeaders() })
    setLetters([letter, ...letters])
  }

  const onCv = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    const form = new FormData()
    form.set('cv', file)
    await sendCv({ data: form, headers: await authHeaders() })
    toast.success('CV saved')
  }

  const onDelete = async (id: string) => {
    await remove({ data: { id }, headers: await authHeaders() })
    setLetters(letters.filter((l) => l.id !== id))
  }

  return (
    <main>
      <input type="file" accept="application/pdf" onChange={onCv} />
      <form onSubmit={onWrite}>
        <input name="company" placeholder="Company" required />
        <textarea name="jobAdvert" placeholder="Paste the job advert" required />
        <textarea name="strengths" placeholder="What are you good at?" />
        <button>Write my letter</button>
      </form>
      {letters.map((l) => (
        <article key={l.id}>
          <h2>{l.company}</h2>
          <ReactMarkdown>{l.body}</ReactMarkdown>
          <button onClick={() => onDelete(l.id)}>Delete</button>
        </article>
      ))}
    </main>
  )
}
