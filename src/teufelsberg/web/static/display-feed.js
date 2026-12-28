/* The live display's feed rows (ADR 0041): events of one actor on one target with the same
   outcome and state, within two minutes, become one row, whatever their types. Outside
   actors of one network (its AS, else its /24 or /48; ADR 0070) count as one actor: a
   scan from several neighbouring addresses is one row, "×N addresses". No DOM here:
   display.js draws the rows, and the tests run this file with Node. */
(function (root) {
  "use strict";

  var GROUP_MS = 120000;
  var MAX_IDS = 50;  // the newest event ids a row keeps, to find its marks

  var REACH = ["knock", null, "aimed", "inside", "advancing"];

  function time(e) { return Date.parse(e.received_at); }

  function who(e) {
    return !e.actor_internal && e.network ? "net:" + e.network : "ip:" + (e.actor || "");
  }

  function key(e) {
    return [who(e), e.peer, e.target, !!e.dismissed, !!e.expected].join("|");
  }

  function start(e) {
    var g = {
      key: key(e), at: time(e), count: 0, ids: [], types: [], full: [], tools: [],
      severity: -1, band: null, ioc: false, c2: false, first: e, actors: [],
      scanner: e.scanner || null, reach: e.reach || null,
      outcome: e.outcome || null
    };
    add(g, e);
    return g;
  }

  function fits(g, e) {
    // what one tool only saw joins what another tool stopped: one row, its outcome
    // (ADR 0076). Two tools that can both stop it and disagree stay two rows.
    var a = g.outcome, b = e.outcome || null;
    // Only for one address: a block of one says nothing of its neighbour.
    if (a !== b && ((a !== "seen" && b !== "seen") || g.actors.length !== 1 || g.actors[0] !== e.actor)) return false;
    return g.key === key(e) && Math.abs(time(e) - g.at) <= GROUP_MS;
  }

  function addTo(list, value) {
    if (value && list.indexOf(value) < 0) list.push(value);
  }

  // A severe type, a listed address or a C2 contact marks the whole row: a group never
  // makes the screen look calmer than its events.
  function add(g, e) {
    g.count += Math.max(Number(e.count || 1), 1);
    g.ids.push(e.id);
    if (g.ids.length > MAX_IDS) g.ids.shift();
    addTo(g.types, e.short_type || e.type);
    addTo(g.full, e.type);
    addTo(g.tools, e.tool);
    addTo(g.actors, e.actor);
    // a research-scanner mark only when every event of the row has it: one address that
    // is not a scanner and the row is unmarked
    if ((e.scanner || null) !== g.scanner) g.scanner = null;
    if (Number(e.severity) > g.severity) {
      g.severity = Number(e.severity);
      g.band = e.band || null;
    }
    if (g.outcome === "seen" && e.outcome !== "seen") g.outcome = e.outcome || null;
    // the furthest of its events; one that code cannot place keeps a row from reading as
    // tries from outside only (ADR 0076)
    var a = REACH.indexOf(g.reach), b = REACH.indexOf(e.reach || null);
    if (b > a) g.reach = e.reach || null;
    g.ioc = g.ioc || e.ioc === true;
    g.c2 = g.c2 || e.c2 === true;
    if (time(e) > g.at) g.at = time(e);
    return g;
  }

  // the first ``max`` types, and how many more there are
  function types(g, max) {
    return { names: g.types.slice(0, max), more: Math.max(g.types.length - max, 0) };
  }

  var api = { GROUP_MS: GROUP_MS, MAX_IDS: MAX_IDS, key: key, start: start, fits: fits, add: add, types: types };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.SeetactFeed = api;
})(typeof window !== "undefined" ? window : this);
