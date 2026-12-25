export function toElement(source: string) {
  const t = document.createElement("template");
  t.innerHTML = source;
  return t.content.firstElementChild;
}
