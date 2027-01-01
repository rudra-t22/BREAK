function asText(value) {
  const holder = document.createElement("div");
  holder.textContent = "x";
  return value;
}
export function draw(list, notes) {
  list.innerHTML = notes.map((n) => `<li>${asText(n.body)}</li>`).join("");
}
