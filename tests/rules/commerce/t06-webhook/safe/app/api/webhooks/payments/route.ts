import { handlePayment } from "@/lib/handle-payment";

export async function POST(request: Request) {
  return handlePayment(await request.text(), request.headers.get("x-signature"));
}
