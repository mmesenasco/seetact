/* Connect a tool, step 1: the search box and the category filters hide rows and
   blocks, and the bar names the choice. Without this script every tool is listed and
   the form works the same. */
(function () {
  "use strict";
  var form = document.querySelector(".tool-form");
  if (!form) return;
  var texts = JSON.parse(document.getElementById("wizard-texts").textContent);
  var search = document.getElementById("tool-search");
  var none = document.getElementById("tool-none");
  var chosen = document.getElementById("tool-chosen");
  var chips = form.querySelectorAll(".chip");
  // a link may open the page on one category (a waiting rule names the kind it needs)
  var start = form.querySelector('.chip[aria-pressed="true"]');
  var category = start ? start.getAttribute("data-filter") : "all";

  function apply() {
    var words = search.value.toLowerCase().split(/\s+/).filter(Boolean);
    var shown = 0;
    form.querySelectorAll(".tool-group").forEach(function (group) {
      var inGroup = 0;
      group.querySelectorAll(".tool").forEach(function (row) {
        var hay = row.getAttribute("data-search");
        var ok = (category === "all" || row.getAttribute("data-class") === category) &&
          words.every(function (w) { return hay.indexOf(w) !== -1; });
        row.hidden = !ok;
        if (ok) inGroup++;
      });
      group.hidden = inGroup === 0;
      shown += inGroup;
    });
    none.hidden = shown !== 0;
  }

  chips.forEach(function (chip) {
    chip.addEventListener("click", function () {
      category = chip.getAttribute("data-filter");
      chips.forEach(function (c) { c.setAttribute("aria-pressed", c === chip ? "true" : "false"); });
      apply();
    });
  });
  search.addEventListener("input", apply);
  if (category !== "all") apply();
  search.addEventListener("keydown", function (e) {
    if (e.key === "Enter") e.preventDefault();  // Enter filters; it does not submit
  });
  form.addEventListener("change", function (e) {
    var input = e.target;
    if (input && input.name === "plugin") {
      chosen.textContent = texts.chosen.replace("{title}", input.getAttribute("data-title"));
    }
  });
})();
