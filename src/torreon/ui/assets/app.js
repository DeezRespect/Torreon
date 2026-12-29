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
      var typed = new URLSearchParams(new FormData(form));
      typed.delete("before");  // the preview does not need them, and they can be long
      typed.delete("accepted");
      fetch("/plot", { method: "POST", body: typed })
        .then(function (r) { return r.ok ? r.text() : Promise.reject(); })
        .then(function (html) { if (turn === latest) plot.innerHTML = html; })
        .catch(function () { /* the server checks everything again on submit */ });
    };
    form.addEventListener("input", function (e) {
      if (e.target.name !== "domains" && e.target.name !== "only") return;
      clearTimeout(timer);
      timer = setTimeout(preview, 250);
    });
    var button = form.querySelector("button");
    var label = button.textContent;
    form.addEventListener("submit", function () {
      button.disabled = true;
      button.textContent = button.dataset.busy;
    });
    // Coming back with the browser button must not leave the form stuck.
    window.addEventListener("pageshow", function () {
      button.disabled = false;
      button.textContent = label;
      if (form.elements.domains.value) preview();
    });
    if (problem) problem.focus();

    // Choosing a file is easier than pasting it. Its text goes to the box below.
    form.querySelectorAll("input[data-into]").forEach(function (picker) {
      picker.hidden = false;
      picker.addEventListener("change", function () {
        if (!picker.files[0]) return;
        picker.files[0].text().then(function (text) { document.getElementById(picker.dataset.into).value = text; });
      });
    });
  }

  // A second click must not start a second scan.
  document.querySelectorAll(".exports form").forEach(function (again) {
    again.addEventListener("submit", function () {
      var button = again.querySelector("button");
      button.disabled = true;
      button.textContent = button.dataset.busy;
    });
  });

  // Simulator: show the result of each tick at once.
  var repairs = document.getElementById("repairs");
  if (repairs) {
    var result = document.getElementById("result");
    var turns = 0;
    var show = function () {
      var turn = ++turns;
      fetch(repairs.action + "/result", { method: "POST", body: new URLSearchParams(new FormData(repairs)) })
        .then(function (r) { return r.ok ? r.text() : Promise.reject(); })
        .then(function (html) { if (turn === turns) result.innerHTML = html; })
        .catch(function () { repairs.submit(); });
    };
    repairs.addEventListener("change", show);
    repairs.addEventListener("click", function (e) {
      var preset = e.target.value;
      if (e.target.name !== "preset") return;
      e.preventDefault();
      repairs.querySelectorAll("input[name=fix]").forEach(function (box) {
        box.checked = preset === "all" || (preset === "major" && box.dataset.main === "1");
      });
      show();
    });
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
          document.title = document.getElementById("p-status").textContent + ", Torreon";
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
