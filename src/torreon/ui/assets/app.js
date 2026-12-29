/* Progressive enhancement only: every page works without this file.
   The server renders all markup, so there is one set of templates. */
(function () {
  "use strict";

  // Home: show the rows that will be scanned while the person types.
  var form = document.getElementById("scan");
  if (form) {
    var plot = document.getElementById("plot");
    var problem = document.getElementById("problem");
    var timer, latest = 0;

    var preview = function () {
      var turn = ++latest;
      fetch("/plot", { method: "POST", body: new URLSearchParams(new FormData(form)) })
        .then(function (r) { return r.ok ? r.text() : Promise.reject(); })
        .then(function (html) { if (turn === latest) plot.innerHTML = html; })
        .catch(function () { /* the server checks everything again on submit */ });
    };
    form.addEventListener("input", function (e) {
      if (e.target.id === "org") return;
      clearTimeout(timer);
      timer = setTimeout(preview, 250);
    });
    form.addEventListener("submit", function () {
      var button = form.querySelector("button");
      button.disabled = true;
      button.textContent = "Starting scan";
    });
    // Coming back with the browser button must not leave the form stuck.
    window.addEventListener("pageshow", function () {
      var button = form.querySelector("button");
      button.disabled = false;
      button.textContent = "Start scan";
      if (form.elements.domains.value) preview();
    });
    if (problem) problem.focus();
  }

  // Progress: replace only the parts that changed, so nothing is announced twice.
  var progress = document.getElementById("progress");
  if (progress) {
    var lost = document.getElementById("lost");
    var misses = 0, started = Date.now();
    var tick = function () {
      fetch(progress.dataset.progress, { cache: "no-store" })
        .then(function (r) {
          if (r.status === 205 || r.status === 404) { location.reload(); return null; }
          return r.ok ? r.text() : Promise.reject();
        })
        .then(function (html) {
          if (html === null) return;
          misses = 0;
          lost.hidden = true;
          var next = new DOMParser().parseFromString(html, "text/html");
          next.querySelectorAll("[id^='p-']").forEach(function (part) {
            var now = document.getElementById(part.id);
            if (now && now.innerHTML !== part.innerHTML) now.innerHTML = part.innerHTML;
          });
          document.title = document.getElementById("p-status").textContent + ", Torreón";
          // A long scan, or a tab left open, does not need two updates per second.
          setTimeout(tick, Date.now() - started < 60000 ? 500 : 2000);
        })
        .catch(function () {
          misses += 1;
          if (misses > 2) lost.hidden = false;
          setTimeout(tick, 1500);
        });
    };
    setTimeout(tick, 300);
  }
})();
