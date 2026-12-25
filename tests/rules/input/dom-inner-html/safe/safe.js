const EMPTY = "<p>Nothing here yet</p>";

export function show(box, message) {
  const clean = DOMPurify.sanitize(message);
  box.textContent = message;
  box.innerHTML = "";
  box.innerHTML = EMPTY;
  box.innerHTML = clean;
  box.innerHTML = DOMPurify.sanitize(message);
  box.insertAdjacentHTML("beforeend", "<hr>");
  box.insertAdjacentHTML("beforeend", clean);
  box.insertAdjacentText("beforeend", message);
  document.write("<p>Loading</p>");
  const copy = box.innerHTML;
  return copy;
}
