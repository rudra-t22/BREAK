export function show(box, review, place) {
  $("#reviews").html("<p>" + review.text + "</p>");
  $("#reviews").append(`<p>${review.text}</p>`);
  box["innerHTML"] = review.text;
  box.append(document.createRange().createContextualFragment(review.text));
  const page = new DOMParser().parseFromString(review.text, "text/html");
  box.append(...page.body.childNodes);
  L.marker(place.position).bindPopup(`<b>${place.name}</b>`);
  new mapboxgl.Popup().setHTML(place.name);
}

export default function handler(req, res) {
  res.status(200).send(`<h1>${req.query.name}</h1>`);
}
