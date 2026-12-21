// Renders the overview charts from server-provided JSON (embedded with json_script, so it is data, not code).
(function () {
  var el = document.getElementById("chart-data");
  if (!el || typeof Chart === "undefined") { return; }
  var d = JSON.parse(el.textContent);
  var blue = "#2563eb";
  function make(id, type, labels, values, opts) {
    var canvas = document.getElementById(id);
    if (!canvas) { return; }
    var ds = { data: values, backgroundColor: (opts && opts.colors) || blue, borderColor: blue };
    if (type === "line") { ds.fill = false; ds.tension = 0.2; }
    new Chart(canvas, {
      type: type,
      data: { labels: labels, datasets: [ds] },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        indexAxis: (opts && opts.horizontal) ? "y" : "x",
        plugins: { legend: { display: type === "doughnut" } },
        scales: type === "doughnut" ? {} : { y: { beginAtZero: true, ticks: { precision: 0 } } }
      }
    });
  }
  make("chart-categories", "bar", d.categories.labels, d.categories.values, { horizontal: true });
  make("chart-severity", "doughnut", d.severity.labels, d.severity.values, { colors: d.severity.colors });
  make("chart-time", "line", d.time.labels, d.time.values);
  make("chart-ips", "bar", d.ips.labels, d.ips.values);
  make("chart-shifts", "bar", d.shifts.labels, d.shifts.values);
})();
