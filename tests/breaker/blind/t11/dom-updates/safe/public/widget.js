(function () {
  const root = document.getElementById("acme-reviews");

  fetch("https://api.example.com/reviews?site=" + root.dataset.site)
    .then((res) => res.json())
    .then((reviews) => {
      root.innerHTML = "<h3>Reviews</h3>";
      reviews.forEach((review) => {
        const row = document.createElement("div");
        row.className = "review";
        row.append(review.name, ": ", review.comment);
        root.appendChild(row);
      });
    });
})();
