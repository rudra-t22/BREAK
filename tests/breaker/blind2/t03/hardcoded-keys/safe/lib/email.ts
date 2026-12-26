import { Resend } from "resend";

const resend = new Resend(process.env.RESEND_API_KEY);

export async function sendWelcomeEmail(to: string, name: string) {
  await resend.emails.send({
    from: "Acme <hello@acme.example>",
    to,
    subject: "Welcome to Acme",
    text: `Hi ${name}, thanks for signing up!`,
  });
}
