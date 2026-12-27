"use server";

import { redirect } from "next/navigation";
import { z } from "zod";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

const listingSchema = z.object({
  title: z.string().min(3).max(100),
  price: z.coerce.number().min(1).max(50_000),
});

export async function createListing(formData: FormData) {
  const session = await auth();
  if (!session) redirect("/login");

  const { title, price } = listingSchema.parse({ title: formData.get("title"), price: formData.get("price") });
  const listing = await prisma.listing.create({
    data: { title, priceCents: Math.round(price * 100), sellerId: session.user.id },
  });
  redirect(`/listings/${listing.id}`);
}
