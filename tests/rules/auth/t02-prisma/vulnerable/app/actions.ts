"use server";

import { z } from "zod";
import { db } from "@/lib/db";

const schema = z.object({ addressId: z.string().uuid(), city: z.string() });

export async function deleteAddress(addressId: string) {
  await db.address.delete({ where: { id: addressId } });
}

export async function editAddress(input: unknown) {
  const { addressId, city } = schema.parse(input);
  await db.address.update({ where: { id: addressId }, data: { city } });
}
