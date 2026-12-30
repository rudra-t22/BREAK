const list = document.getElementById('reports');

function addReport(report) {
  const item = document.createElement('li');
  item.innerHTML = `<h3>${report.title}</h3><p>${report.details}</p><small>${report.trail}, ${report.status}</small>`;
  list.appendChild(item);
}

async function load() {
  const response = await fetch('/api/reports');
  const reports = await response.json();
  document.getElementById('count').innerHTML = `<b>${reports.length}</b> latest reports`;
  reports.forEach(addReport);
}

load();
