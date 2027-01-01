import DOMPurify from 'isomorphic-dompurify'
import { marked } from 'marked'

export function ReplyBubble({ body, fromAgent }: { body: string; fromAgent: boolean }) {
  const html = DOMPurify.sanitize(marked.parse(body, { async: false }))
  return (
    <div className={fromAgent ? 'bubble agent' : 'bubble'}>
      <div dangerouslySetInnerHTML={{ __html: html }} />
    </div>
  )
}
