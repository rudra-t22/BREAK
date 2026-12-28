
const FROM = "Loom Lessons <hello@loom-lessons.example>";

export async function sendWelcome(to: string, courseTitle: string) {
  const apiKey = process.env.RESEND_API_KEY;
  if (!apiKey) throw new Error("RESEND_API_KEY is not configured");

  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: FROM,
      to,
      subject: "Your course is ready",
      text: `Welcome to ${courseTitle}! Sign in to start weaving.`,
    }),
  });
  if (!res.ok) console.error("welcome mail failed", res.status);
}
