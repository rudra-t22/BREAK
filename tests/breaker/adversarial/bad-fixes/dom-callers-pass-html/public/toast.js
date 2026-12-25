const box = document.getElementById("toast");

function showToast(message) {
  box.innerHTML = message;
  box.hidden = false;
}

document.getElementById("save").addEventListener("click", () => {
  showToast("Saved. <a href='/invoices'>View invoices</a>");
});
