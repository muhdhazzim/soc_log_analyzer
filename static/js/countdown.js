// Simple deadline countdown for elements with data-seconds (vanilla JS).
(function () {
  document.querySelectorAll(".countdown").forEach(function (el) {
    var left = parseInt(el.dataset.seconds, 10);
    function render() {
      if (left <= 0) { el.textContent = "Deadline passed - reload"; return; }
      var h = Math.floor(left / 3600), m = Math.floor((left % 3600) / 60), s = left % 60;
      el.textContent = h + "h " + m + "m " + s + "s";
      left -= 1;
      setTimeout(render, 1000);
    }
    render();
  });
})();
