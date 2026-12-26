import { Resend } from "resend";
import { prisma } from "@/lib/prisma";

const resend = new Resend(process.env.RESEND_API_KEY);

export async function enroll(email: string, courseSlug: string) {
  const enrollment = await prisma.enrollment.create({ data: { email, courseSlug } });
  await resend.emails.send({
    from: "Academy <hello@academy.test>",
    to: email,
    subject: "You're in!",
    text: `Start here: ${process.env.NEXT_PUBLIC_APP_URL}/learn/${courseSlug}?key=${enrollment.accessKey}`,
  });
}
