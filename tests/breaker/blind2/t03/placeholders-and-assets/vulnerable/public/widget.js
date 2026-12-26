(function () {
  var API_KEY = "sk-proj-FAKEfake9876543210";
  var button = document.createElement("button");
  button.textContent = "Ask AI";
  button.addEventListener("click", function () {
    fetch("https://api.openai.com/v1/models", {
      headers: { Authorization: "Bearer " + API_KEY },
    });
  });
  document.body.appendChild(button);
})();
