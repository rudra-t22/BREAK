import { h } from "./format.js";
export function cards(el, groups) {
  el.innerHTML = groups
    .map((g) => `<section><h2>${h(g.title)}</h2><ul>${g.cards.map((c) => `<li>${h(c.label)}</li>`).join("")}</ul></section>`)
    .join("");
}
