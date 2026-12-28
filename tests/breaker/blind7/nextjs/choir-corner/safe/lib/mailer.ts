import { Resend } from "resend";

const resend = new Resend(process.env.RESEND_API_KEY);

export async function mailEveryone(addresses: string[], subject: string, text: string) {
  await resend.batch.send(
    addresses.map((to) => ({ from: "Choir Corner <news@choircorner-demo.example>", to, subject, text }))
  );
}
