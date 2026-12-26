"use server";

import { db } from "@/lib/db";
import { assertOwner, getUser } from "@/lib/auth";

export async function deleteAddress(addressId: string) {
  const user = await getUser();
  await assertOwner(user, addressId);
  await db.address.delete({ where: { id: addressId } });
}

export async function saveAddress(city: string) {
  const user = await getUser();
  await db.address.update({ where: { id: user.addressId }, data: { city } });
}
