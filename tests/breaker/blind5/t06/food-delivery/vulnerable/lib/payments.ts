export async function processPayment(orderId: string, amountCents: number) {
  await new Promise((resolve) => setTimeout(resolve, 1500));
  console.log(`Charging ${amountCents} for order ${orderId}`);
  return { success: true, reference: `txn_${orderId}` };
}
