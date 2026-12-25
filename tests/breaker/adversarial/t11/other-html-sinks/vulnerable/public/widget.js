export function renderReview(review) {
  $("#reviews").html("<p>" + review.text + "</p>");
}

export function renderNotice(notice) {
  const fragment = document.createRange().createContextualFragment(notice.text);
  document.body.append(fragment);
}
