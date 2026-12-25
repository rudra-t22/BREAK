function escapeHtml(value: string) {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function showTooltip(el: HTMLElement, username: string) {
  el.innerHTML = `<span class="tooltip">${escapeHtml(username)}</span>`;
}

export function showSpinner(el: HTMLElement) {
  el.insertAdjacentHTML("beforeend", '<span class="spinner"></span>');
}
