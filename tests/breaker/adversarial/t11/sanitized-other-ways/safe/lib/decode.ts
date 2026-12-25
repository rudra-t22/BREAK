// The content of a textarea is only text, so no element or script is ever made.
export function decodeEntities(text: string) {
  const el = document.createElement("textarea");
  el.innerHTML = text;
  return el.value;
}
