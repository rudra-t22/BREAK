import { Resend } from "resend";

const resend = new Resend("re_FAKEfake_FAKEfakeFAKEfake");

export async function mailEveryone(addresses: string[], subject: string, text: string) {
  await resend.batch.send(
    addresses.map((to) => ({ from: "Choir Corner <news@choircorner-demo.example>", to, subject, text }))
  );
}
