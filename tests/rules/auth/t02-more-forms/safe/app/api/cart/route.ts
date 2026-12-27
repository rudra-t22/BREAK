export async function DELETE(req: Request) {
  const { itemId } = await req.json();
  const cart = await getCart();
  await prisma.cartItem.delete({ where: { id: itemId, cartId: cart.id } });
}
