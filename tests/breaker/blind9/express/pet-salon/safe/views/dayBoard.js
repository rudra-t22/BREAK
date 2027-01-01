const { escapeHtml } = require("./escape");

function row(v) {
  return `<tr>
    <td>${escapeHtml(v.pet_name)}</td>
    <td>${escapeHtml(v.full_name)}</td>
    <td>${escapeHtml(v.service)}</td>
    <td>${escapeHtml(v.status)}</td>
    <td>${escapeHtml(v.care_notes)}</td>
  </tr>`;
}

function dayBoard(visits) {
  return `<!doctype html>
<title>Today</title>
<table>
  <tr><th>Pet</th><th>Owner</th><th>Service</th><th>Status</th><th>Notes</th></tr>
  ${visits.map(row).join("")}
</table>`;
}

module.exports = { dayBoard };
