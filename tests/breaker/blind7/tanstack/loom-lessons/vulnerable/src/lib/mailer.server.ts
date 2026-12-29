const RESEND_API_KEY = "re_FAKEfake_FAKEfakeFAKEfake";
const FROM = "Loom Lessons <hello@loom-lessons.example>";

export async function sendWelcome(to: string, courseTitle: string) {
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: FROM,
      to,
      subject: "Your course is ready",
      text: `Welcome to ${courseTitle}! Sign in to start weaving.`,
    }),
  });
  if (!res.ok) console.error("welcome mail failed", res.status);
}
