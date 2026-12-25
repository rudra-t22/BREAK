export function decodeEntities(text: string) {
  const el = document.createElement("textarea");
  el.innerHTML = text;
  return el.value;
}
