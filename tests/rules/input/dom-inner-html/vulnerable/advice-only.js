export function show(box, message, page) {
  box.innerHTML = page.bodyHtml;
  box.innerHTML = `<li>${message}</li>`;
  box.innerHTML += message;
  box.outerHTML = message;
  box.insertAdjacentHTML("beforeend", message);
  document.write(message);
}
