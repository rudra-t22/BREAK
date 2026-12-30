const list = document.getElementById('reports');

function addReport(report) {
  const item = document.createElement('li');
  const title = document.createElement('h3');
  const details = document.createElement('p');
  const where = document.createElement('small');
  title.textContent = report.title;
  details.textContent = report.details;
  where.textContent = `${report.trail}, ${report.status}`;
  item.append(title, details, where);
  list.appendChild(item);
}

async function load() {
  const response = await fetch('/api/reports');
  const reports = await response.json();
  document.getElementById('count').innerHTML = `<b>${reports.length}</b> latest reports`;
  reports.forEach(addReport);
}

load();
