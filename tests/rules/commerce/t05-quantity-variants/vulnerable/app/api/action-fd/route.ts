"use server";
export async function reserve(formData: FormData) {
  const guests = Number(formData.get("guests"));
  await prisma.reservation.create({ data: { roomId, guests } });
}
