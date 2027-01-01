function esc(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
export function drawMembers(box, members) {
  box.innerHTML = members.map((m) => `<li title="${esc(m.bio)}">${esc(m.name)}</li>`).join("");
}
