export async function markPaid(id) { await prisma.order.update({ where: { id }, data: { status: "paid" } }); }
