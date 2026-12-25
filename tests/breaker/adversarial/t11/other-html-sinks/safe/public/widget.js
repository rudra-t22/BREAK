export function renderReview(review) {
  $("#reviews").append($("<p>").text(review.text));
}
