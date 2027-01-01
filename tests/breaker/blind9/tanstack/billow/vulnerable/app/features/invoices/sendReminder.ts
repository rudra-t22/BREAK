const RESEND_API_KEY = 're_FAKEfake_FAKEfakeFAKEfake'

export async function sendReminder(to: string, shareToken: string) {
  await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${RESEND_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      from: 'billing@example.com',
      to,
      subject: 'Invoice reminder',
      text: `Your invoice is waiting: ${location.origin}/pay/${shareToken}`,
    }),
  })
}
