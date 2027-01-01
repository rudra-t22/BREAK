import { loadStripe } from "@stripe/stripe-js";
import { collection, getDocs } from "firebase/firestore";
import { confirmOrder, createOrder, db, ready } from "./firebase";
import { addDish, basketLines } from "./basket";

const stripeReady = loadStripe("pk_test_FAKEfakeFAKEfake");
const notice = document.querySelector<HTMLParagraphElement>("#notice")!;

async function showMenu() {
  await ready;
  const dishes = await getDocs(collection(db, "menu"));
  const list = document.querySelector("#menu")!;
  dishes.forEach((dish) => {
    const { name, priceCents } = dish.data() as { name: string; priceCents: number };
    const button = document.createElement("button");
    button.textContent = `${name} £${(priceCents / 100).toFixed(2)}`;
    button.addEventListener("click", () => addDish({ dishId: dish.id, name, priceCents }));
    const item = document.createElement("li");
    item.append(button);
    list.append(item);
  });
}

document.querySelector("#checkout")!.addEventListener("click", async () => {
  const { data } = await createOrder({ lines: basketLines() });
  const stripe = (await stripeReady)!;
  const elements = stripe.elements({ clientSecret: data.clientSecret });
  elements.create("payment").mount("#payment-element");
  const confirm = document.querySelector<HTMLButtonElement>("#confirm")!;
  confirm.hidden = false;
  confirm.onclick = async () => {
    const outcome = await stripe.confirmPayment({ elements, redirect: "if_required" });
    if (outcome.error) {
      notice.textContent = outcome.error.message ?? "Payment failed";
      return;
    }
    await confirmOrder({ orderId: data.orderId });
    notice.textContent = "Thanks, see you at the van!";
  };
});

showMenu();
