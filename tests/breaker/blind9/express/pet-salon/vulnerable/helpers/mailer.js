const MAILER_KEY = "SG.FAKEfakeFAKEfake.FAKEfakeFAKEfake";

async function sendMail(to, subject, text) {
  await fetch("https://api.sendgrid.com/v3/mail/send", {
    method: "POST",
    headers: { Authorization: `Bearer ${MAILER_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      personalizations: [{ to: [{ email: to }] }],
      from: { email: "hello@pawsalon.example" },
      subject,
      content: [{ type: "text/plain", value: text }],
    }),
  });
}

module.exports = { sendMail };
