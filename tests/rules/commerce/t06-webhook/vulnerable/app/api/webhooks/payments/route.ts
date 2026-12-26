import { handlePayment } from "@/lib/handle-payment";

export const POST = async (request: Request) => handlePayment(request);
