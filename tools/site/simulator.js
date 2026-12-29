/* The repair simulator of the project page. The app does this in Python
   (torreon/repairs.py); this copy only works on the demo data above. */
(function () {
  "use strict";
  var demo = JSON.parse(document.getElementById("demo").textContent);
  var form = document.getElementById("repairs");
  var rows = document.querySelectorAll(".wall tbody tr");
  var cases = form.querySelectorAll(".meter li");
  var words = demo.words;

  function fill(text, values) {
    return text.replace(/\{(\w+)\}/g, function (_, k) { return values[k]; });
  }

  function gradeOf(score) {
    return demo.grades.find(function (g) { return score >= g[1]; })[0];
  }

  // Change a block only when its state changes, so nothing flickers.
  function draw(block, state, accepted, label) {
    var name = "block is-" + state + (accepted ? " accepted" : "");
    if (block.className === name && block.title === label) return;
    block.className = name;
    block.title = label;
    var letter = demo.states[state].letter;
    block.innerHTML = (letter ? '<b aria-hidden="true">' + letter + "</b>" : "") + '<span class="vh"></span>';
    block.lastChild.textContent = label;
  }

  function show() {
    var done = {};
    form.querySelectorAll("input:checked").forEach(function (box) {
      box.value.split(",").forEach(function (t) { done[t] = true; });
    });
    var scores = [], open = demo.cases.map(function () { return null; });

    demo.domains.forEach(function (d, i) {
      var left = d.issues.filter(function (x) { return !done[x.title]; });
      var blocks = rows[i].querySelectorAll(".block");
      d.issues.forEach(function (x) {
        var here = left.filter(function (y) { return y.check === x.check; });
        if (!here.length) return draw(blocks[x.check], "fixed", false, words.fixed);
        var state = here[0].state;
        var names = here.map(function (y) { return demo.titles[y.title]; }).join("; ");
        draw(blocks[x.check], state, here.every(function (y) { return y.accepted; }), demo.states[state].name + ": " + names);
      });

      if (d.score !== null) {
        var points = 100 - left.reduce(function (sum, x) { return sum + demo.weights[x.state]; }, 0);
        if (left.some(function (x) { return x.state === "critical"; })) points = Math.min(points, demo.cap);
        points = Math.max(0, points);
        scores.push(points);
        var text = fill(words.grade, { grade: "<b>" + gradeOf(points) + "</b>", score: points });
        if (points !== d.score) text += " " + fill(words.was, { grade: gradeOf(d.score), score: d.score });
        rows[i].querySelector(".standing").innerHTML = text;
      }

      var present = {};
      left.forEach(function (x) { present[x.title] = x.state; });
      demo.cases.forEach(function (routes, k) {
        routes.forEach(function (route) {
          if (!route.every(function (t) { return t in present; })) return;
          route.forEach(function (t) {
            if (open[k] === null || demo.weights[present[t]] > demo.weights[open[k]]) open[k] = present[t];
          });
        });
      });
    });

    var mean = Math.round(scores.reduce(function (a, b) { return a + b; }, 0) / scores.length);
    document.getElementById("meter-score").textContent = mean;
    var count = 0;
    open.forEach(function (state, k) {
      if (state) count += 1;
      cases[k].className = state ? "" : "done";
      cases[k].firstElementChild.className = "block is-" + (state || "fixed");
    });
    form.querySelector(".meter-count").textContent = fill(count === 1 ? words.open_one : words.open_many, { n: count });
  }

  form.addEventListener("change", show);
  form.addEventListener("submit", function (e) { e.preventDefault(); });
  form.addEventListener("click", function (e) {
    if (e.target.tagName !== "BUTTON") return;
    form.querySelectorAll("input").forEach(function (box) {
      box.checked = e.target.value === "all" || (e.target.value === "main" && "main" in box.dataset);
    });
    show();
  });
  form.reset();
  form.hidden = false;
  show();
})();
