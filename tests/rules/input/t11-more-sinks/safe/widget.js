export function show(box, review, place) {
  $("#reviews").append($("<p>").text(review.text));
  $("#reviews").append("<hr>");
  const old = $("#reviews").html();
  box.append(review.text);
  const label = document.createElement("b");
  label.textContent = place.name;
  L.marker(place.position).bindPopup(label);
  L.marker(place.position).bindPopup("<b>Shop</b>");
  new mapboxgl.Popup().setText(place.name);
  return old;
}

export default function handler(req, res) {
  res.status(200).send({ name: req.query.name });
}
