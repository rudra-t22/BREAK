"use server";

import { redirect } from "next/navigation";
import { prisma } from "@/lib/prisma";
import { stripe } from "@/lib/stripe";

export async function buyCourse(formData: FormData) {
  const course = await prisma.course.findUniqueOrThrow({
    where: { slug: String(formData.get("slug")) },
  });

  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [{ price: course.stripePriceId, quantity: 1 }],
    success_url: `${process.env.NEXT_PUBLIC_APP_URL}/courses/thanks`,
  });
  redirect(session.url!);
}
