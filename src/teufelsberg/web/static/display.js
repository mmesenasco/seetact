/* The live display (ADR 0041). Reads /display/data/summary every minute and
   /display/data/feed every 5 seconds. Every value from the server is set as text or as
   an attribute, never parsed as HTML: addresses and event types come from attackers.
   The only markup inserted is the map, a static file of this server.
   No libraries; the CSP allows no inline script. */
(function () {
  "use strict";

  var root = document.getElementById("live");
  if (!root) return;
  var T = JSON.parse(document.getElementById("i18n").textContent);
  var SITE = root.getAttribute("data-site");
  var SIGNED_IN = root.getAttribute("data-signed-in") === "yes";
  var SVG = "http://www.w3.org/2000/svg";
  var SUMMARY_MS = 60000, FEED_MS = 5000, STALE_MS = 180000, PULSE_MS = 2000;
  var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  var lastOk = Date.now(), lastOkAt = new Date(), cursor = null, firstFeed = true;
  var level = null, world = null, overlay = null, site = null, arcs = [], queue = [];

  function $(id) { return document.getElementById(id); }
  function fmt(text, values) {
    return String(text).replace(/\{(\w+)\}/g, function (m, k) {
      return values[k] === undefined || values[k] === null ? m : String(values[k]);
    });
  }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function svg(tag, attrs) {
    var e = document.createElementNS(SVG, tag);
    for (var k in attrs) if (Object.prototype.hasOwnProperty.call(attrs, k)) e.setAttribute(k, String(attrs[k]));
    return e;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function num(n) { return Number(n || 0).toLocaleString(); }
  /* times in the site's time zone (Settings, Site); the server's time base stays UTC */
  var TZ = root.getAttribute("data-timezone") || "UTC";
  var POLAR = root.getAttribute("data-picture") === "polar";
  var formats = {};
  function formatter(seconds) {
    var key = TZ + (seconds ? "s" : "m");
    if (!formats[key]) {
      var opts = { hour: "2-digit", minute: "2-digit", hourCycle: "h23", timeZone: TZ };
      if (seconds) opts.second = "2-digit";
      try { formats[key] = new Intl.DateTimeFormat("en-GB", opts); }
      catch (err) { TZ = "UTC"; opts.timeZone = "UTC"; formats[key] = new Intl.DateTimeFormat("en-GB", opts); }
    }
    return formats[key];
  }
  function hhmm(iso, seconds) {
    return formatter(seconds).format(new Date(iso));
  }
  function url(path, extra) {
    var q = SIGNED_IN ? "site=" + encodeURIComponent(SITE) : "";
    if (extra) q = q ? q + "&" + extra : extra;
    return path + (q ? "?" + q : "");
  }

  function get(path) {
    return fetch(path, { credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" } })
      .then(function (r) {
        if (r.status === 401) {
          window.location.assign(SIGNED_IN ? "/login" : "/display");  // revoked: back to pairing
          throw new Error("unauthenticated");
        }
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then(function (data) {
        lastOk = Date.now();
        lastOkAt = new Date();
        return data;
      });
  }

  /* --- silence is not safety: old figures say so ---------------------------------- */
  function checkStale() {
    var stale = Date.now() - lastOk > STALE_MS;
    var box = $("stale");
    root.classList.toggle("is-stale", stale);
    box.hidden = !stale;
    if (stale) box.textContent = fmt(T.stale, { time: lastOkAt.toISOString().slice(11, 16) });
  }

  function tick() {
    var now = new Date();
    $("clock").textContent = formatter(false).format(now);
    $("utc").textContent = now.toISOString().slice(11, 16);
    checkStale();
  }

  /* --- header ------------------------------------------------------------------------ */
  function renderState(data) {
    if (data.site_label) $("site-label").textContent = data.site_label;
    if (data.timezone && data.timezone !== TZ) {
      TZ = data.timezone;
      formats = {};
      $("clock-zone").textContent = TZ;
      $("clock-utc").hidden = TZ === "UTC";
      tick();
    }
    var c = data.counters;
    // three questions, in this order (ADR 0076)
    var q = data.questions, box = $("q-inside");
    box.classList.toggle("yes", q.inside > 0);
    $("kpi-inside").textContent = q.inside ? (q.inside === 1 ? T.inside_one : fmt(T.inside_many, { n: num(q.inside) })) : T.inside_none;
    // no sign is not proof: say when nobody would see one, or when tools are silent
    var doubt = q.inside ? "" : data.state.confidence !== "ok" ? T.inside_sources : !q.inside_watched ? T.inside_unwatched : "";
    $("kpi-inside-note").textContent = doubt;
    $("kpi-inside-note").hidden = !doubt;
    $("q-look").classList.toggle("yes", q.look > 0);
    $("kpi-look").textContent = num(q.look);
    $("kpi-knocking").textContent = num(q.knocking);
    $("kpi-knocking").title = c.events === 1 ? T.hover_one_event : fmt(T.hover_events, { n: num(c.events), addresses: num(c.addresses) });
    // about seetact itself (ADR 0065): never counted as an attack, said apart
    var so = $("seetact-open"), open = data.seetact_open || 0;
    so.hidden = !open;
    so.textContent = open === 1 ? T.seetact_open_one : open ? fmt(T.seetact_open_many, { n: num(open) }) : "";
    var lv = data.state.level;
    $("level-text").textContent = lv ? fmt(T.level, { level: lv }) : T.no_level;
    $("conf-text").textContent = fmt(T.confidence, { confidence: data.state.confidence });
    var body = document.body;
    for (var i = 1; i <= 5; i++) body.classList.remove("lvl-" + i);
    body.classList.toggle("no-level", !lv);
    if (lv) body.classList.add("lvl-" + lv);
    if (level !== null && lv !== level && !reduced) {
      var badge = $("level");
      badge.classList.remove("flash");
      void badge.offsetWidth;
      badge.classList.add("flash");
    }
    level = lv;
  }

  /* --- map --------------------------------------------------------------------------- */
  function loadMap() {
    if (POLAR) return Promise.resolve();  // drawn from the summary alone, no world map
    var holder = $("map");
    return fetch(root.getAttribute("data-map"), { credentials: "same-origin" })
      .then(function (r) { return r.text(); })
      .then(function (text) {
        var doc = new DOMParser().parseFromString(text, "image/svg+xml");
        world = document.importNode(doc.documentElement, true);
        var countries = world.querySelector(".countries");
        if (countries) countries.id = "world-countries";  // drawn again in the inset
        world.setAttribute("preserveAspectRatio", "xMidYMid meet");
        var crop = holder.getAttribute("data-viewbox");
        if (crop) world.setAttribute("viewBox", crop);  // the empty far south left out
        holder.appendChild(world);
        overlay = svg("g", { "class": "overlay" });
        world.appendChild(overlay);
      });
  }

  function curve(x1, y1, x2, y2) {
    var mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
    var dx = x2 - x1, dy = y2 - y1, len = Math.sqrt(dx * dx + dy * dy) || 1;
    var lift = Math.min(len * 0.25, 90);
    var cx = mx + (dy / len) * lift, cy = my - Math.abs(dx / len) * lift;
    return "M" + x1 + " " + y1 + "Q" + cx + " " + cy + " " + x2 + " " + y2;
  }

  /* An attacker's colour and shape (UI review, December 2026): a red diamond when an
     indicator list names it, a yellow dot when lists are there and none names it, a light
     red dot when there is no list to check against; an amber triangle when there is
     something to look at. */
  function tone(c, lists) {
    if (!lists) return "suspect";
    return (c.listed ? "listed" : "unlisted");
  }
  function attacker(parent, c, r, lists) {
    var t = tone(c, lists);
    if (t === "listed") {
      var d = r * 1.25;
      parent.appendChild(svg("path", {
        "class": "mark listed", d: "M" + c.x + " " + (c.y - d) + "L" + (c.x + d) + " " + c.y + "L" + c.x + " " + (c.y + d) + "L" + (c.x - d) + " " + c.y + "Z"
      }));
    } else {
      parent.appendChild(svg("circle", { "class": "mark " + t, cx: c.x, cy: c.y, r: r.toFixed(3) }));
    }
    /* to look at (ADR 0076): a warning triangle around the point, told apart by its shape and not
       only by a fill at wall distance */
    if (c.look) {
      var R = r * 2.6, pts = [];
      [-90, 30, 150].forEach(function (a) {
        var t = a * Math.PI / 180;
        pts.push((c.x + R * Math.cos(t)).toFixed(3) + " " + (c.y + R * Math.sin(t)).toFixed(3));
      });
      parent.appendChild(svg("path", { "class": "mark-open", d: "M" + pts.join("L") + "Z" }));
    }
  }
  /* What a point says: a transparent target a little larger than the point, and one panel
     beside it. A pointer over the point shows it at once; a click or a tap keeps it until
     the next one elsewhere, or Escape. The map is drawn again every minute, so the panel
     is not a child of the point: it finds the same place again, or goes with it.
     textContent only: the data stays text. */
  var tip = null, tipFor = null, tipKept = false;
  function placeTip(hit) {
    var b = hit.getBoundingClientRect(), t = tip.getBoundingClientRect(), gap = 8;
    var left = Math.max(gap, Math.min(b.left + b.width / 2 - t.width / 2, window.innerWidth - gap - t.width));
    var top = b.top - gap - t.height;
    if (top < gap) top = b.bottom + gap;
    tip.style.left = Math.round(left) + "px";
    tip.style.top = Math.round(top) + "px";
  }
  function showTip(hit) {
    clear(tip);
    hit.says.forEach(function (line, i) {
      var row = document.createElement(i ? "span" : "b");
      row.textContent = line;
      tip.appendChild(row);
    });
    tip.hidden = false;
    tipFor = hit.key;
    placeTip(hit);
  }
  function hideTip() {
    tip.hidden = true;
    tipFor = null;
    tipKept = false;
  }
  function refreshTip() {
    if (!tip || tipFor === null) return;
    var same = null;
    Array.prototype.forEach.call($("map").querySelectorAll(".hit"), function (h) { if (h.key === tipFor) same = h; });
    if (same) showTip(same); else hideTip();
  }
  function startTips() {
    tip = $("map-tip");
    var map = $("map");
    function hitOf(event) { return event.target.closest ? event.target.closest(".hit") : null; }
    map.addEventListener("mouseover", function (event) {
      var hit = hitOf(event);
      if (hit && !tipKept) showTip(hit);
    });
    map.addEventListener("mouseout", function (event) {
      if (hitOf(event) && !tipKept) hideTip();
    });
    document.addEventListener("click", function (event) {
      var hit = hitOf(event);
      if (hit && !(tipKept && tipFor === hit.key)) {
        showTip(hit);
        tipKept = true;
      } else if (tipFor !== null && !tip.contains(event.target)) {
        hideTip();
      }
    });
    document.addEventListener("keydown", function (event) { if (event.key === "Escape") hideTip(); });
  }
  function hover(parent, p, r, k, name, inset) {
    var d = p.detail;
    if (!d) return;
    var lines = [name];
    if (d.places && d.places.length) lines.push(fmt(T.hover_places, { places: d.places.join(", ") }));
    lines.push(d.events === 1 ? T.hover_one_event
      : d.addresses === 1 ? fmt(T.hover_events_one_address, { n: num(d.events) })
      : fmt(T.hover_events, { n: num(d.events), addresses: num(d.addresses) }));
    if (d.blocked) lines.push(fmt(T.hover_blocked, { n: num(d.blocked) }));
    if (p.look) lines.push(T.hover_look);
    if (d.listed) {
      lines.push(d.lists.length ? fmt(T.hover_listed, { n: num(d.listed), lists: d.lists.join(", ") })
        : fmt(T.hover_listed_unnamed, { n: num(d.listed) }));
    }
    if (d.types.length) lines.push(fmt(T.hover_types, { types: d.types.join(", ") }));
    if (d.last_at) lines.push(fmt(T.hover_last, { time: hhmm(d.last_at) }));
    var hit = svg("circle", { "class": "hit", cx: p.x, cy: p.y, r: Math.max(r, 8 * k).toFixed(3) });
    hit.says = lines;
    hit.key = (inset ? "inset|" : "") + (p.code || p.country || "") + "|" + (p.city || "") + "|" + name;
    parent.appendChild(hit);
  }
  function countryName(m, code) {
    for (var i = 0; i < m.marked.length; i++) if (m.marked[i].code === code) return m.marked[i].name;
    return code;
  }
  function arcClass(a, lists) {
    return "arc-in " + (lists ? (a.listed ? "listed" : "unlisted") : "suspect") + (a.look ? " open" : "");
  }

  /* map units per screen pixel: labels and markers keep a readable size on any screen */
  function unit() {
    var w = world ? world.getBoundingClientRect().width : 0;
    var vb = world ? world.viewBox.baseVal : null;
    return w > 0 && vb && vb.width ? vb.width / w : 1;
  }

  /* The zoom (UI review, December 2026): the places with events, the site and the
     addresses your hosts reached, with a margin, fill the free area between the tiles
     (#map-focus); never more than the whole crop, never closer than MIN_SPAN map units,
     so a single place still shows its region. Outside the stacked layout the map is
     the page's background, so the view box covers the whole layer and is placed so that
     the box of points lands in the free area. */
  var MIN_SPAN = 140, MARGIN = 0.18;
  function crop() {
    var v = ($("map").getAttribute("data-viewbox") || "0 0 1000 440").split(/\s+/).map(Number);
    return { x: v[0], y: v[1], w: v[2], h: v[3] };
  }
  function fitMap(m) {
    var holder = $("map");
    var hr = holder.getBoundingClientRect();
    if (hr.width < 10 || hr.height < 10) return;
    var focus = $("map-focus");
    var fr = focus ? focus.getBoundingClientRect() : null;
    if (!fr || fr.width < 60 || fr.height < 40) fr = hr;
    var fx = fr.left - hr.left, fy = fr.top - hr.top, fw = fr.width, fh = fr.height;
    var full = crop();
    var pts = [];
    function add(p) { if (p && p.x !== null && p.x !== undefined) pts.push(p); }
    add(m.site); m.marked.forEach(add); m.arcs.forEach(add); m.outbound.forEach(add);
    var b;
    if (pts.length < 2) {
      b = full;
    } else {
      var x1 = Infinity, y1 = Infinity, x2 = -Infinity, y2 = -Infinity;
      pts.forEach(function (p) { x1 = Math.min(x1, p.x); y1 = Math.min(y1, p.y); x2 = Math.max(x2, p.x); y2 = Math.max(y2, p.y); });
      var w = Math.max(x2 - x1, MIN_SPAN), h = Math.max(y2 - y1, MIN_SPAN * fh / fw);
      w *= 1 + 2 * MARGIN; h *= 1 + 2 * MARGIN;
      b = { x: (x1 + x2) / 2 - w / 2, y: (y1 + y2) / 2 - h / 2, w: w, h: h };
    }
    var s = Math.min(fw / b.w, fh / b.h);
    s = Math.max(s, Math.min(fw / full.w, fh / full.h));  // never smaller than the whole crop
    var cx = b.x + b.w / 2, cy = b.y + b.h / 2;
    var vx = cx - (fx + fw / 2) / s, vy = cy - (fy + fh / 2) / s;
    world.setAttribute("viewBox", [vx, vy, hr.width / s, hr.height / s].map(function (n) { return n.toFixed(2); }).join(" "));
    world.setAttribute("preserveAspectRatio", "xMidYMid meet");
    return { x: vx + fx / s, y: vy + fy / s, w: fw / s, h: fh / s };  // the free area, in map units
  }

  var lastMap = null;
  function renderMap(m) {
    lastMap = m;
    var note = $("map-note");
    var notes = [];
    if (!m.available) notes.push(T.no_map);
    if (m.partial) notes.push(T.partial);
    note.hidden = !notes.length;
    note.textContent = notes.join(" ");
    var legend = [];
    if (m.site.kev) legend.push(fmt(T.kev, { n: m.site.kev }));
    if (m.site.decoys_touched) legend.push(fmt(T.decoys, { n: m.site.decoys_touched }));
    $("site-legend").textContent = legend.length ? legend.join(", ") : $("site-legend").textContent;
    var withLists = !!m.lists;
    Array.prototype.forEach.call(document.querySelectorAll(".lg-lists"), function (n) { n.hidden = !withLists; });
    Array.prototype.forEach.call(document.querySelectorAll(".lg-nolists"), function (n) { n.hidden = withLists; });
    if (!world) return;
    var free = fitMap(m);
    var k = unit();
    var classes = {};
    m.countries.forEach(function (c) { classes[c.code] = "c" + c.class; });
    var paths = world.querySelectorAll(".countries path");
    for (var i = 0; i < paths.length; i++) {
      var code = paths[i].getAttribute("data-c");
      paths[i].setAttribute("class", classes[code] || "");
    }
    clear(overlay);
    arcs = [];
    site = m.site.x !== null ? m.site : null;
    if (site) {
      m.arcs.forEach(function (a) {
        if (a.x === null) return;
        var p = svg("path", { "class": arcClass(a, m.lists), d: curve(a.x, a.y, site.x, site.y) });
        overlay.appendChild(p);
        // where the arc starts: under the country's mark, or a city of its own
        overlay.appendChild(svg("circle", { "class": "arc-origin", cx: a.x, cy: a.y, r: (2 * k).toFixed(2) }));
        arcs.push({ path: p, country: a.country, city: a.city });
      });
      m.outbound.forEach(function (o) {
        if (o.x === null) return;
        var p = svg("path", { "class": "arc-out" + (o.c2 ? " active" : ""), d: curve(site.x, site.y, o.x, o.y) });
        overlay.appendChild(p);
      });
    }
    var max = m.marked.length ? m.marked[0].count : 1;
    // the inset only when the zoom still leaves the site's surroundings crowded
    var region = site && REGION_W / k < 220 ? insetRegion(m, site) : null;
    var place = region ? insetPlace(m, region, k, free) : null;
    if (!place) region = null;
    var taken = site ? [box(site.x, site.y, 10 * k)] : [];
    m.marked.forEach(function (c, i) {
      if (c.x === null) return;
      var r = (3 + 6 * Math.sqrt(c.count / max)) * k;
      attacker(overlay, c, r, m.lists);
      taken.push(box(c.x, c.y, r));
    });
    m.marked.forEach(function (c, i) {
      // the inset names the points around the site; elsewhere the six busiest
      if (c.x === null || i >= 6 || (region && inside(region, c))) return;
      var r = (3 + 6 * Math.sqrt(c.count / max)) * k;
      label(overlay, c, r, k, 12, taken);
    });
    // hover targets last, above the labels: country marks, then where arcs start
    m.marked.forEach(function (c) {
      if (c.x === null) return;
      hover(overlay, c, (3 + 6 * Math.sqrt(c.count / max)) * k * 1.25, k, c.name);
    });
    m.arcs.forEach(function (a) {
      if (a.x === null || m.marked.some(function (c) { return c.x === a.x && c.y === a.y; })) return;
      hover(overlay, a, 2 * k, k, a.name || countryName(m, a.country));
    });
    m.outbound.forEach(function (o) {
      if (o.x === null) return;
      var h = 4.5 * k;
      overlay.appendChild(svg("rect", {
        "class": "mark-out", x: o.x - h, y: o.y - h, width: 2 * h, height: 2 * h,
        transform: "rotate(45 " + o.x + " " + o.y + ")"
      }));
    });
    if (site) {
      overlay.appendChild(svg("circle", { "class": "site-ring", cx: site.x, cy: site.y, r: 9 * k }));
      overlay.appendChild(svg("circle", { "class": "site-core", cx: site.x, cy: site.y, r: 3.5 * k }));
    }
    if (region) renderInset(m, region, max, k, place);
    refreshTip();
  }

  /* --- the polar picture (UI review, December 2026) -------------------------------------
     Chosen per screen in Settings → Displays instead of the world map: the site at the
     centre of the free area, each marked country by the direction it lies in from the site
     (north up) and its distance on three rings: up to 2,000 km, up to 6,000 km, farther.
     The same shapes and colours as the map; the site's own country sits on the centre. */
  var RINGS = [2000, 6000, 12000];
  function bearing(a, b) {
    var r = Math.PI / 180, f1 = a.lat * r, f2 = b.lat * r, dl = (b.lon - a.lon) * r;
    var y = Math.sin(dl) * Math.cos(f2);
    var x = Math.cos(f1) * Math.sin(f2) - Math.sin(f1) * Math.cos(f2) * Math.cos(dl);
    return Math.atan2(y, x);  // radians, clockwise from north
  }
  function distance(a, b) {
    var r = Math.PI / 180, f1 = a.lat * r, f2 = b.lat * r;
    var h = Math.pow(Math.sin((f2 - f1) / 2), 2) +
      Math.cos(f1) * Math.cos(f2) * Math.pow(Math.sin((b.lon - a.lon) * r / 2), 2);
    return 2 * 6371 * Math.asin(Math.min(1, Math.sqrt(h)));
  }
  // a third of the radius per ring, linear inside each ring
  function ringRadius(km, R) {
    var lo = 0;
    for (var i = 0; i < RINGS.length; i++) {
      if (km <= RINGS[i]) return R * (i + (km - lo) / (RINGS[i] - lo)) / RINGS.length;
      lo = RINGS[i];
    }
    return R;
  }
  function renderPolar(m) {
    lastMap = m;
    var holder = $("map");
    var hr = holder.getBoundingClientRect();
    if (hr.width < 10 || hr.height < 10) return;
    var note = $("map-note");
    var withLists = !!m.lists;
    Array.prototype.forEach.call(document.querySelectorAll(".lg-lists"), function (n) { n.hidden = !withLists; });
    Array.prototype.forEach.call(document.querySelectorAll(".lg-nolists"), function (n) { n.hidden = withLists; });
    var legend = [];
    if (m.site.kev) legend.push(fmt(T.kev, { n: m.site.kev }));
    if (m.site.decoys_touched) legend.push(fmt(T.decoys, { n: m.site.decoys_touched }));
    if (legend.length) $("site-legend").textContent = legend.join(", ");
    if (!world) {
      world = svg("svg", { "class": "world polar", "aria-hidden": "true" });
      holder.appendChild(world);
    }
    world.setAttribute("viewBox", "0 0 " + hr.width.toFixed(1) + " " + hr.height.toFixed(1));
    clear(world);
    var notes = [];
    if (!m.available) notes.push(T.no_map);
    var s = m.site;
    if (s.lat === null || s.lat === undefined) notes.push(T.polar_no_site);
    note.hidden = !notes.length;
    note.textContent = notes.join(" ");
    if (notes.length && (s.lat === null || s.lat === undefined)) return;
    var focus = $("map-focus");
    var fr = focus ? focus.getBoundingClientRect() : null;
    if (!fr || fr.width < 60 || fr.height < 60) fr = hr;
    var cx = fr.left - hr.left + fr.width / 2, cy = fr.top - hr.top + fr.height / 2;
    var R = Math.max(40, Math.min(fr.width, fr.height) / 2 - 18);
    var g = svg("g", { "class": "polar-grid" });
    g.appendChild(svg("path", { d: "M" + cx + " " + (cy - R - 10) + "V" + (cy + R + 10) + "M" + (cx - R - 10) + " " + cy + "H" + (cx + R + 10) }));
    RINGS.forEach(function (km, i) {
      var r = R * (i + 1) / RINGS.length;
      g.appendChild(svg("circle", { "class": "ring", cx: cx, cy: cy, r: r.toFixed(1) }));
      // on the south-east diagonal, where the label is least in the way of the marks
      var t = svg("text", { "class": "ring-label", x: (cx + r * 0.7071 + 4).toFixed(1), y: (cy + r * 0.7071 + 12).toFixed(1) });
      t.textContent = i < RINGS.length - 1 ? fmt(T.polar_km, { n: num(km) }) : T.polar_farther;
      g.appendChild(t);
    });
    var north = svg("text", { "class": "ring-label north", x: cx + 5, y: (cy - R - 2).toFixed(1) });
    north.textContent = T.polar_north;
    g.appendChild(north);
    world.appendChild(g);
    function place(p) {
      if (p.lat === null || p.lat === undefined) return null;
      var a = bearing(s, p), d = ringRadius(distance(s, p), R);
      return { x: cx + Math.sin(a) * d, y: cy - Math.cos(a) * d };
    }
    var max = m.marked.length ? m.marked[0].count : 1;
    var taken = [box(cx, cy, 14)];
    var drawn = [];
    m.outbound.forEach(function (o) {
      var q = place(o);
      if (!q) return;
      world.appendChild(svg("path", { "class": "arc-out", d: "M" + cx + " " + cy + "L" + q.x.toFixed(1) + " " + q.y.toFixed(1) }));
      var h = 5;
      world.appendChild(svg("rect", { "class": "mark-out", x: q.x - h, y: q.y - h, width: 2 * h, height: 2 * h, transform: "rotate(45 " + q.x + " " + q.y + ")" }));
      taken.push(box(q.x, q.y, h + 2));
    });
    m.marked.forEach(function (c) {
      var q = place(c);
      if (!q) return;
      var r = 4 + 8 * Math.sqrt(c.count / max);
      var p = { x: q.x, y: q.y, listed: c.listed, look: c.look, name: c.name, code: c.code, count: c.count, detail: c.detail };
      attacker(world, p, r, m.lists);
      taken.push(box(q.x, q.y, r));
      drawn.push({ p: p, r: r });
    });
    drawn.forEach(function (d) {
      label(world, { x: d.p.x, y: d.p.y, name: d.p.name + " · " + num(d.p.count) }, d.r, 1, 13, taken);
    });
    world.appendChild(svg("circle", { "class": "site-ring", cx: cx, cy: cy, r: 10 }));
    world.appendChild(svg("circle", { "class": "site-core", cx: cx, cy: cy, r: 4 }));
    drawn.forEach(function (d) { hover(world, d.p, d.r * 1.25, 1, d.p.name); });
    refreshTip();
  }

  /* --- labels that do not cover each other or the site ---------------------------------- */
  function box(x, y, r) { return { x1: x - r, y1: y - r, x2: x + r, y2: y + r }; }
  function hits(a, list) {
    return list.some(function (b) { return a.x1 < b.x2 && a.x2 > b.x1 && a.y1 < b.y2 && a.y2 > b.y1; });
  }
  // right of the point, else left, above, below; skipped when every place is taken. With
  // ``bounds`` (the inset's region) a label never runs past its edge: when the name does
  // not fit, the country code is tried, and then nothing.
  function label(parent, c, r, k, px, taken, bounds) {
    if (bounds && !placeLabel(parent, c, c.name, r, k, px, taken, bounds) && c.code) {
      placeLabel(parent, c, c.code, r, k, px, taken, bounds);
      return;
    }
    if (!bounds) placeLabel(parent, c, c.name, r, k, px, taken, null);
  }
  function placeLabel(parent, c, name, r, k, px, taken, bounds) {
    var w = name.length * px * 0.58 * k, h = px * k, gap = 3 * k;
    var places = [
      [c.x + r + gap, c.y + h * 0.35, "start"],
      [c.x - r - gap, c.y + h * 0.35, "end"],
      [c.x, c.y - r - gap, "middle"],
      [c.x, c.y + r + gap + h * 0.8, "middle"]
    ];
    for (var i = 0; i < places.length; i++) {
      var x = places[i][0], y = places[i][1], a = places[i][2];
      var x1 = a === "start" ? x : a === "end" ? x - w : x - w / 2;
      var b = { x1: x1, y1: y - h * 0.85, x2: x1 + w, y2: y + h * 0.15 };
      var within = !bounds || (b.x1 >= bounds.x && b.x2 <= bounds.x + bounds.w &&
        b.y1 >= bounds.y && b.y2 <= bounds.y + bounds.h);
      if (within && !hits(b, taken)) {
        taken.push(b);
        var t = svg("text", { "class": "label", x: x, y: y, "text-anchor": a, "font-size": (px * k).toFixed(2) });
        t.textContent = name;
        parent.appendChild(t);
        return true;
      }
    }
    return false;
  }

  /* --- the inset: the site's surroundings, enlarged, when they are crowded ------------- */
  var REGION_W = 84, REGION_H = 56, INSET_MIN = 3;
  function insetRegion(m, s) {
    var r = { x: s.x - REGION_W / 2, y: s.y - REGION_H / 2, w: REGION_W, h: REGION_H };
    var n = m.marked.filter(function (c) { return c.x !== null && inside(r, c); }).length;
    n += m.outbound.filter(function (o) { return o.x !== null && inside(r, o); }).length;
    return n >= INSET_MIN ? r : null;
  }
  function inside(r, p) { return p.x >= r.x && p.x <= r.x + r.w && p.y >= r.y && p.y <= r.y + r.h; }

  /* a point's mark and its label (to the right, up to about 110 pixels) reach past its
     centre: the inset keeps clear of all of it, not only of the centre (field
     test) */
  function near(r, p, k) {
    var m = 14 * k;
    return p.x >= r.x - m - 110 * k && p.x <= r.x + r.w + m && p.y >= r.y - m && p.y <= r.y + r.h + m;
  }

  function insetPlace(m, region, k, free) {
    var vb = world.viewBox.baseVal;
    var area = free || { x: vb.x, y: vb.y, w: vb.width, h: vb.height };
    // 220 pixels wide, in the free area's corner that covers the fewest points (lower
    // left first, where the South Pacific usually is) and never the site's own region
    var px = Math.min(220, 0.4 * area.w / k, 0.6 * (area.h / k) * REGION_W / REGION_H);
    if (px < 120) return null;  // no room for it: the map's own zoom has to do
    var W = px * k, H = W * REGION_H / REGION_W, pad = 8 * k;
    var pts = [m.site].concat(m.marked, m.arcs, m.outbound).filter(function (p) { return p && p.x !== null; });
    var best = null;
    [[0, 1], [1, 1], [1, 0], [0, 0]].forEach(function (c) {
      var r = { x: area.x + pad + c[0] * (area.w - W - 2 * pad), y: area.y + pad + c[1] * (area.h - H - 2 * pad), w: W, h: H };
      var n = pts.filter(function (p) { return near(r, p, k); }).length;
      var overlapsRegion = r.x < region.x + region.w && r.x + W > region.x && r.y < region.y + region.h && r.y + H > region.y;
      if (overlapsRegion) n += 1000;
      if (!best || n < best.n) best = { n: n, r: r };
    });
    return best.n >= 1000 ? null : best.r;
  }

  function renderInset(m, region, max, k, place) {
    var X = place.x, Y = place.y, W = place.w, H = place.h;
    var zoom = W / REGION_W, ki = k / zoom;  // map units per pixel inside the inset
    // where it comes from on the map
    overlay.appendChild(svg("rect", { "class": "inset-frame", x: region.x, y: region.y, width: region.w, height: region.h }));
    var g = svg("g", { "class": "inset" });
    g.appendChild(svg("rect", { "class": "inset-bg", x: X, y: Y, width: W, height: H }));
    var lens = svg("svg", {
      x: X, y: Y, width: W, height: H,
      viewBox: region.x + " " + region.y + " " + region.w + " " + region.h,
      preserveAspectRatio: "xMidYMid slice"
    });
    // a copy of the countries with their activity shades: a <use> clone is not reached by
    // the page's rules, and its countries came out black
    var countries = world.querySelector("#world-countries");
    if (countries) {
      var copy = countries.cloneNode(true);
      copy.removeAttribute("id");
      lens.appendChild(copy);
    }
    var s = site, taken = [box(s.x, s.y, 10 * ki)];
    m.arcs.forEach(function (a) {
      if (a.x === null || !inside(region, a)) return;
      lens.appendChild(svg("path", { "class": arcClass(a, m.lists), d: curve(a.x, a.y, s.x, s.y) }));
      lens.appendChild(svg("circle", { "class": "arc-origin", cx: a.x, cy: a.y, r: (2 * ki).toFixed(3) }));
    });
    var shown = m.marked.filter(function (c) { return c.x !== null && inside(region, c); });
    shown.forEach(function (c) {
      var r = (3 + 6 * Math.sqrt(c.count / max)) * ki;
      attacker(lens, c, r, m.lists);
      taken.push(box(c.x, c.y, r));
    });
    m.outbound.forEach(function (o) {
      if (o.x === null || !inside(region, o)) return;
      var h = 4.5 * ki;
      lens.appendChild(svg("rect", { "class": "mark-out", x: o.x - h, y: o.y - h, width: 2 * h, height: 2 * h, transform: "rotate(45 " + o.x + " " + o.y + ")" }));
    });
    lens.appendChild(svg("circle", { "class": "site-ring", cx: s.x, cy: s.y, r: 9 * ki }));
    lens.appendChild(svg("circle", { "class": "site-core", cx: s.x, cy: s.y, r: 3.5 * ki }));
    shown.forEach(function (c) {
      var r = (3 + 6 * Math.sqrt(c.count / max)) * ki;
      label(lens, c, r, ki, 11, taken, region);
    });
    shown.forEach(function (c) {
      hover(lens, c, (3 + 6 * Math.sqrt(c.count / max)) * ki * 1.25, ki, c.name, true);
    });
    m.arcs.forEach(function (a) {
      if (a.x === null || !inside(region, a) || shown.some(function (c) { return c.x === a.x && c.y === a.y; })) return;
      hover(lens, a, 2 * ki, ki, a.name || countryName(m, a.country), true);
    });
    g.appendChild(lens);
    g.appendChild(svg("rect", { "class": "inset-border", x: X, y: Y, width: W, height: H }));
    overlay.appendChild(g);
  }

  /* one pulse along an arc at most every 2 s; a burst becomes one stronger pulse */
  function pulse() {
    if (reduced || !queue.length || !overlay) { queue = []; return; }
    var counts = {};
    queue.forEach(function (k) { counts[k] = (counts[k] || 0) + 1; });
    queue = [];
    var best = null, n = 0;
    for (var k in counts) if (counts[k] > n) { best = k; n = counts[k]; }
    var arc = null;
    arcs.forEach(function (a) { if (!arc && (a.country + "|" + (a.city || "")) === best) arc = a; });
    if (!arc) arcs.forEach(function (a) { if (!arc && a.country === best.split("|")[0]) arc = a; });
    if (!arc) return;
    var dot = svg("circle", { "class": "pulse", r: Math.min(3 + n, 8) * unit() });
    overlay.appendChild(dot);
    var length = arc.path.getTotalLength(), start = null, duration = 1400;
    function step(ts) {
      if (start === null) start = ts;
      var t = Math.min((ts - start) / duration, 1);
      var pt = arc.path.getPointAtLength(length * t);
      dot.setAttribute("cx", pt.x.toFixed(1));
      dot.setAttribute("cy", pt.y.toFixed(1));
      dot.setAttribute("opacity", String(1 - t * 0.6));
      if (t < 1) window.requestAnimationFrame(step);
      else overlay.removeChild(dot);
    }
    window.requestAnimationFrame(step);
  }

  /* --- panels ------------------------------------------------------------------------ */
  function renderTactics(data) {
    var list = $("tactics");
    var note = $("tactics-note");
    clear(list);
    var seen = data.tactics.some(function (t) { return t.count > 0; });
    // nobody reports tactics and none arrived: the week's rhythm takes the tile, and a
    // line says the kill chain is not watched (never fourteen calm cells)
    var blind = !data.tactics_watched && !seen;
    list.hidden = blind;
    // an SVG element has no .hidden property: set the attribute itself
    if (blind) $("rhythm").removeAttribute("hidden"); else $("rhythm").setAttribute("hidden", "");
    $("tactics-head").hidden = blind;
    $("rhythm-head").hidden = !blind;
    $("rhythm-scale").hidden = !blind;
    if (blind) {
      // the heading says the kill chain is not watched; the why is behind its (i) and on
      // the sources page, where a tool can be connected
      renderRhythm(data.rhythm);
      note.textContent = data.rhythm && data.rhythm.total ? "" : T.rhythm_empty;
      note.className = "note";
      return;
    }
    data.tactics.forEach(function (t, i) {
      var li = el("li");
      var n = t.count;
      var name = T.tactics[i];
      if (n > 0) {
        var level = n >= 1000 ? 4 : n >= 100 ? 3 : n >= 10 ? 2 : 1;
        li.className = t.tactic === "command-and-control" ? "c2" : "t" + level;
        li.title = fmt(T.tactic_seen, { name: name, n: num(n) });
      } else if (t.watched) {
        li.className = "quiet";
        li.title = fmt(T.tactic_quiet, { name: name });
      } else {
        li.className = "blind";
        li.title = fmt(T.tactic_unwatched, { name: name });
      }
      li.appendChild(el("span", "name", name));
      li.appendChild(el("span", "n", n ? num(n) : t.watched ? "0" : ""));
      list.appendChild(li);
    });
    var parts = [];
    if (data.tactics_watched < data.tactics.length) parts.push(T.tactics_partial);
    if (data.tactics_unmapped) parts.push(fmt(data.tactics_unmapped === 1 ? T.unmapped_one : T.unmapped, { n: num(data.tactics_unmapped) }));
    note.textContent = parts.join(" ");
    note.className = "note";
  }

  /* seven days by 24 hours of hostile events: the darker, the busier (log scale, so a
     single burst does not flatten the week); hours still to come are left empty */
  var lastRhythm = null;
  /* the darkest shade starts at the 95th percentile of the week's busy hours, so one odd
     hour (a burst) cannot flatten the rest of the week into the palest shades */
  function percentile(values, p) {
    if (!values.length) return 1;
    var sorted = values.slice().sort(function (a, b) { return a - b; });
    return Math.max(1, sorted[Math.min(sorted.length - 1, Math.floor(p * (sorted.length - 1)))]);
  }

  function renderRhythm(r) {
    var box = $("rhythm");
    clear(box);
    if (!r) return;
    lastRhythm = r;
    // drawn in the tile's own pixels, so the cells fill it and the labels stay legible:
    // text never under 11 px; when the rows are shorter than the text, every other day is
    // named (today always), never smaller
    var rows = r.days.length;
    var size = box.getBoundingClientRect();
    // the box's own size: a larger drawing would be scaled down whole, text included
    var W = Math.max(size.width, 240), H = Math.max(size.height, rows * 8 + 18);
    var font = Math.max(11, Math.min(13, (H - 18) / rows - 3));
    var LEFT = Math.ceil(font * 3.4), TOP = 1, BOTTOM = font + 4, GAP = W > 600 ? 3 : 2;
    var CW = (W - LEFT) / 24, CH = (H - TOP - BOTTOM) / rows;
    box.setAttribute("viewBox", "0 0 " + W + " " + H);
    var busy = [], peak = { n: 0, row: -1, h: -1 };
    r.days.forEach(function (d, row) {
      d.hours.forEach(function (n, h) {
        if (n) busy.push(n);
        if (n !== null && n > peak.n) peak = { n: n, row: row, h: h };
      });
    });
    var cap = percentile(busy, 0.95);
    var scale = Math.log(cap + 1) || 1;
    r.days.forEach(function (d, row) {
      var y = TOP + row * CH;
      var last = row === rows - 1;
      if (last || CH >= font + 1 || (rows - 1 - row) % 2 === 0) {
        var label = svg("text", { "class": last ? "day today" : "day", x: LEFT - 5, y: y + (CH - GAP) / 2 + font * .35, "font-size": font });
        label.textContent = last ? T.today : T.weekdays[d.weekday];
        box.appendChild(label);
      }
      d.hours.forEach(function (n, h) {
        if (n === null) return;
        var cls = "cell";
        if (n > 0) cls += " r" + (n >= cap ? 5 : Math.max(1, Math.min(5, Math.ceil((5 * Math.log(n + 1)) / scale))));
        if (last && h === r.current_hour) cls += " now";
        if (row === peak.row && h === peak.h) cls += " peak-cell";
        var rect = svg("rect", { "class": cls, x: LEFT + h * CW, y: y, width: CW - GAP, height: CH - GAP, rx: 1.5 });
        var title = svg("title", {});
        title.textContent = fmt(T.rhythm_cell, { day: d.day, hour: (h < 10 ? "0" : "") + h, n: num(n) });
        rect.appendChild(title);
        box.appendChild(rect);
      });
    });
    // fewer hour labels when the cells are narrow, never smaller text
    (CW * 6 < font * 3 ? [0, 12] : [0, 6, 12, 18]).forEach(function (h) {
      var t = svg("text", { "class": "hour", x: LEFT + h * CW, y: H - 2, "font-size": font });
      t.textContent = (h < 10 ? "0" : "") + h;
      box.appendChild(t);
    });
    // the scale: an empty cell, the five shades, and the busiest hour of the week
    // (outlined in the grid)
    var key = $("rhythm-scale");
    clear(key);
    key.appendChild(el("span", null, T.rhythm_scale));
    ["", " r1", " r2", " r3", " r4", " r5"].forEach(function (c) { key.appendChild(el("i", "sw" + c)); });
    key.appendChild(el("span", null, T.rhythm_more));
    if (peak.row >= 0) {
      // the busiest hour: its count in the scale, when and where on hover (outlined)
      var highest = el("span", "busiest", fmt(T.rhythm_highest, { n: num(peak.n) }));
      highest.title = fmt(T.rhythm_highest_at, {
        n: num(peak.n),
        day: peak.row === rows - 1 ? T.today : r.days[peak.row].day,
        hour: (peak.h < 10 ? "0" : "") + peak.h
      });
      key.appendChild(highest);
    }
  }

  /* the level box's sparkline, shown instead of the timeline on short screens */
  function renderSpark(data) {
    var box = $("spark");
    clear(box);
    var hours = data.timeline.hours, W = 120, H = 28, STRIP = 5;
    var max = Math.max.apply(null, hours.map(function (h) { return h.events; }).concat([1]));
    var step = W / hours.length;
    hours.forEach(function (h, i) {
      var hgt = ((H - STRIP - 3) * h.events) / max;
      if (h.events) box.appendChild(svg("rect", { "class": "hbar", x: i * step + .3, y: H - STRIP - 1 - hgt, width: step - .6, height: hgt }));
    });
    levelRuns(hours).forEach(function (run) {
      box.appendChild(svg("rect", { "class": run.level === null ? "band unknown" : "band l" + run.level, x: run.start * step, y: H - STRIP, width: (run.end - run.start) * step, height: STRIP }));
    });
  }

  /* events per hour as bars, and under them the level as a band of its own colours with
     the level written in it: no legend to read, no colour to learn */
  function levelRuns(hours) {
    var runs = [];
    hours.forEach(function (h, i) {
      var last = runs[runs.length - 1];
      if (last && last.level === h.level) last.end = i + 1;
      else runs.push({ level: h.level, start: i, end: i + 1 });
    });
    return runs;
  }

  var lastTimeline = null;
  function renderTimeline(data) {
    lastTimeline = data;
    var box = $("timeline");
    clear(box);
    // the note under the chart first: it takes from the chart's height
    var fresh = (data.new_sources || []).filter(function (s) { return s.events > 0; });
    var note = $("new-sources");
    note.hidden = !fresh.length;
    note.textContent = !fresh.length ? "" : fresh.length === 1
      ? fmt(fresh[0].events === 1 ? T.new_source_one : T.new_source, { n: num(fresh[0].events), name: fresh[0].name })
      : fmt(T.new_sources, { n: num(fresh.reduce(function (a, s) { return a + s.events; }, 0)), names: fresh.map(function (s) { return s.name; }).join(", ") });
    // 560 units wide, as tall as the tile allows: the bars take the extra height
    var size = box.getBoundingClientRect();
    var W = 560, H = size.width > 0 ? Math.max(150, Math.round((W * size.height) / size.width)) : 150;
    var hours = data.timeline.hours, TOP = 18, BH = 26, BAND = H - 52, BASE = BAND - 6;
    box.setAttribute("viewBox", "0 0 " + W + " " + H);
    var step = W / hours.length;
    var defs = svg("defs", {});
    var pat = svg("pattern", { id: "tl-hatch", width: 6, height: 6, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" });
    pat.appendChild(svg("path", { "class": "hatch", d: "M0 0V6" }));
    defs.appendChild(pat);
    box.appendChild(defs);
    var max = Math.max.apply(null, hours.map(function (h) { return h.events; }).concat([1]));
    var peak = -1;
    hours.forEach(function (h, i) {
      if (peak < 0 || h.events > hours[peak].events) peak = i;
      var hgt = ((BASE - TOP) * h.events) / max;
      var r = svg("rect", { "class": "hbar", x: (i * step + 1).toFixed(1), y: (BASE - hgt).toFixed(1), width: (step - 2).toFixed(1), height: Math.max(hgt, h.events ? 1.5 : 0).toFixed(1) });
      var title = svg("title", {});
      title.textContent = fmt(h.level === null ? T.hour_cell_unknown : T.hour_cell, { time: hhmm(h.start), n: num(h.events), level: h.level });
      r.appendChild(title);
      box.appendChild(r);
    });
    box.appendChild(svg("line", { "class": "base", x1: 0, x2: W, y1: BASE + .5, y2: BASE + .5 }));
    if (peak >= 0 && hours[peak].events > 0) {
      var px = Math.min(Math.max(peak * step + step / 2, 50), W - 50);
      var pt = svg("text", { "class": "peak", x: px, y: TOP - 4 });
      pt.textContent = fmt(T.peak, { n: num(hours[peak].events), time: hhmm(hours[peak].start) });
      box.appendChild(pt);
    }
    // where a source started or stopped reporting: more seen is not more happening
    var from = Date.parse(hours[0].start), edge = -99;
    (data.timeline.sources || []).forEach(function (s) {
      var x = ((Date.parse(s.at) - from) / 3600000) * step;
      if (!(x >= 0 && x <= W)) return;
      var text = fmt(s.kind === "started" ? T.source_started : T.source_stopped, { name: s.name });
      box.appendChild(svg("line", { "class": "source-mark", x1: x, x2: x, y1: TOP + 2, y2: BASE }));
      var room = Math.abs(x - edge) > 90;
      edge = x;
      var t = svg("text", { "class": "source-text", x: x > W / 2 ? x - 5 : x + 5, y: TOP + 14, "text-anchor": x > W / 2 ? "end" : "start" });
      if (room) t.textContent = text;
      var title = svg("title", {});
      title.textContent = text + ", " + hhmm(s.at);
      var hit = svg("rect", { "class": "hit", x: x - 5, y: TOP, width: 10, height: BASE - TOP });
      hit.appendChild(title);
      box.appendChild(t);
      box.appendChild(hit);
    });
    levelRuns(hours).forEach(function (run) {
      var x = run.start * step, w = (run.end - run.start) * step;
      var known = run.level !== null;
      box.appendChild(svg("rect", { "class": known ? "band l" + run.level : "band unknown", x: x + .5, y: BAND, width: w - 1, height: BH, rx: 2 }));
      var text = known ? (w >= 64 ? fmt(T.band_level, { level: run.level }) : w >= 14 ? String(run.level) : "")
        : (w >= 64 ? T.band_unknown : "");
      if (text) {
        var bt = svg("text", { "class": known ? "band-text" : "band-text unknown", x: x + w / 2, y: BAND + BH / 2 + 5 });
        bt.textContent = text;
        box.appendChild(bt);
      }
    });
    var labels = [[0, "start", hhmm(hours[0].start)], [W / 2, "middle", hhmm(hours[12].start)], [W, "end", T.now]];
    labels.forEach(function (l) {
      var t = svg("text", { "class": "hour", x: l[0], y: BAND + BH + 16, "text-anchor": l[1] });
      t.textContent = l[2];
      box.appendChild(t);
    });
  }

  function renderTargets(data) {
    var list = $("targets");
    clear(list);
    var max = data.targets.length ? data.targets[0].count : 1;
    data.targets.forEach(function (t) {
      var li = el("li");
      li.appendChild(el("span", "name", t.name));
      var track = el("span", "track");
      var fill = el("span", "fill");
      fill.style.width = Math.max(2, Math.round((100 * t.count) / max)) + "%";
      track.appendChild(fill);
      li.appendChild(track);
      li.appendChild(el("span", "n", num(t.count)));
      list.appendChild(li);
    });
    var ports = $("ports");
    clear(ports);
    data.ports.forEach(function (p) { ports.appendChild(el("li", null, p.port + " · " + num(p.count))); });
    renderOrganisations(data.organisations);
  }

  // who announces the busiest addresses (ADR 0070): context, never a reason to look calmer
  function renderOrganisations(orgs) {
    var list = $("organisations"), note = $("organisations-note");
    clear(list);
    if (!orgs) return;
    note.textContent = orgs.available ? (orgs.items.length ? "" : T.orgs_none) : T.orgs_unavailable;
    var max = orgs.items.length ? orgs.items[0].count : 1;
    orgs.items.forEach(function (o) {
      var li = el("li");
      li.appendChild(el("span", "name", o.name));
      var track = el("span", "track");
      var fill = el("span", "fill");
      fill.style.width = Math.max(2, Math.round((100 * o.count) / max)) + "%";
      track.appendChild(fill);
      li.appendChild(track);
      li.appendChild(el("span", "n", num(o.count)));
      li.title = (o.addresses === 1 ? T.orgs_one_address : fmt(T.orgs_addresses, { n: num(o.addresses) }))
        + (o.scanners ? " " + fmt(T.orgs_scanners, { n: num(o.scanners) }) : "");
      list.appendChild(li);
    });
  }

  function age(iso) {
    var s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
    if (s < 60) return T.age_now;
    if (s < 3600) return fmt(T.age_min, { n: Math.floor(s / 60) });
    if (s < 172800) return fmt(T.age_h, { n: Math.floor(s / 3600) });
    return fmt(T.age_d, { n: Math.floor(s / 86400) });
  }

  function renderSources(data) {
    var list = $("sources");
    clear(list);
    data.sources.forEach(function (s) {
      var key = s.status === "ok" ? "source_ok" : s.status === "stale" ? "source_stale"
        : s.status === "error" ? "source_error" : "source_other";
      var label = fmt(T[key], { name: s.name, status: s.status });
      // the latest sign of life (heartbeat, poll or event), aged here and not when the
      // summary was made; a source known only by its events says so
      var text = !s.liveness_known ? fmt(T.source_unknown, { source: label })
        : s.alive_at ? fmt(T.source_age, { source: label, age: age(s.alive_at) }) : label;
      var li = el("li", s.status === "ok" ? (s.liveness_known ? null : "unknown") : "warn", text);
      var said = s.alive_at ? [hhmm(s.alive_at, true)] : [];
      if (s.events) said.push(fmt(T.source_blocked, { n: num(s.events), blocked: num(s.blocked) }));
      if (said.length) li.title = said.join("\n");
      list.appendChild(li);
    });
  }

  function summary() {
    return get(url("/display/data/summary")).then(function (data) {
      renderState(data);
      // an administrator chose the other picture for this screen: load it
      if (data.picture && (data.picture === "polar") !== POLAR) { window.location.reload(); return; }
      if (POLAR) renderPolar(data.map); else renderMap(data.map);
      renderTactics(data);
      renderTimeline(data);
      renderSpark(data);
      renderTargets(data);
      renderSources(data);
      applyMarks(data.feed_marks);
    }).catch(function () { /* the stale notice says it */ });
  }

  /* --- feed -------------------------------------------------------------------------- */
  /* rows of one actor on one target, same outcome, within two minutes: one row
     (display-feed.js); the summary says which events raised the level or were part of a
     correlation, since both come after the event */
  var F = window.SeetactFeed;
  var marks = { raised: {}, correlated: {} };

  // a translated sentence with its placeholders filled by elements, so each field keeps
  // its own style and the target can shorten first
  function fill(parent, template, nodes) {
    template.split(/(\{[a-z_]+\})/).forEach(function (part) {
      var m = /^\{([a-z_]+)\}$/.exec(part);
      if (m && nodes[m[1]]) parent.appendChild(nodes[m[1]]);
      else if (part) parent.appendChild(document.createTextNode(part));
    });
  }

  function who(e) {
    var line = el("span", "who");
    var country = e.country ? el("span", "cc", e.country) : null;
    var actor = el("span", "data actor", e.actor || "–");
    if (e.actor_internal && e.peer) {
      fill(line, e.country ? T.feed_out : T.feed_out_no_country, {
        actor: actor, peer: el("span", "data target", e.peer), country: country
      });
    } else if (e.target) {
      fill(line, e.country ? T.feed_line : T.feed_line_no_country, {
        actor: actor, country: country, target: el("span", "data target", e.target)
      });
    } else {
      fill(line, e.country ? T.feed_from : T.feed_from_no_country, { actor: actor, country: country });
    }
    return line;
  }

  function drawWhat(li) {
    var g = li.group, what = li.querySelector(".what");
    clear(what);
    what.appendChild(el("span", "tool", g.tools.join(", ")));
    var t = F.types(g, 3);
    var names = el("span", "types data", t.names.join(", "));
    what.appendChild(names);
    if (t.more) what.appendChild(el("span", "more", fmt(T.types_more, { n: t.more })));
    if (g.count > 1) what.appendChild(el("span", "rep", fmt(T.repeated, { n: num(g.count) })));
    // neighbours of one network in one row (ADR 0070): the first address, and how many
    var actor = li.querySelector(".actor");
    if (actor && g.actors.length > 1) {
      actor.textContent = fmt(T.feed_addresses, { actor: g.actors[0], n: num(g.actors.length) });
      actor.title = (g.first.network_label ? g.first.network_label + ": " : "") + g.actors.join(", ");
    }
    li.title = g.full.join(", ");
    li.querySelector(".bar").className = "bar sev-" + (g.reach === "knock" ? "info" : g.band && g.band.key ? g.band.key : "info");
    li.querySelector("time").textContent = hhmm(new Date(g.at).toISOString(), true);
  }

  function drawState(li) {
    var g = li.group, e = g.first, box = li.querySelector(".state");
    clear(box);
    var label = e.dismissed ? ["dismissed", T.dismissed] : e.expected ? ["expected", T.expected]
      : g.outcome === "blocked" ? ["blocked", T.blocked]
      : g.outcome === "not_blocked" ? ["not-blocked", T.not_blocked]
      : g.outcome === "seen" ? ["seen", T.seen] : null;
    // how far it got comes first; a try from outside needs no label (ADR 0076)
    var reach = e.dismissed || e.expected ? null
      : g.reach === "aimed" ? ["aimed", T.aimed]
      : g.reach === "inside" ? ["inside", T.inside]
      : g.reach === "advancing" ? ["inside", T.advancing] : null;
    if (reach) box.appendChild(el("span", "lbl " + reach[0], reach[1]));
    if (label) {
      var said = el("span", "lbl " + label[0], label[1]);
      if (g.outcome === "seen") said.title = T.seen_long;
      box.appendChild(said);
    }
    if (g.c2) box.appendChild(el("span", "lbl c2", T.c2));
    else if (g.ioc) box.appendChild(el("span", "lbl listed", T.listed));
    // a research scanner still counts as hostile: told apart, not hidden (ADR 0070)
    if (g.scanner) box.appendChild(el("span", "lbl scanner", fmt(T.scanner, { name: g.scanner })));
    var raised = g.ids.some(function (id) { return marks.raised[id]; });
    var correlated = g.ids.some(function (id) { return marks.correlated[id]; });
    li.classList.toggle("raised", raised);
    li.classList.toggle("correlated", correlated && !raised);
    if (raised || correlated) {
      var text = raised ? T.raised : T.correlated;
      var mark = el("span", "mark", raised ? "\u25B2" : "\u25C6");
      mark.title = text;
      mark.appendChild(el("span", "txt", " " + text));
      box.appendChild(mark);
    }
    var minutes = Math.floor((Date.now() - g.at) / 60000);
    var age = li.querySelector(".age");
    age.textContent = minutes >= 60 ? fmt(T.age_hours, { n: Math.floor(minutes / 60) })
      : minutes >= 1 ? fmt(T.age_minutes, { n: minutes }) : T.age_just_now;
  }

  function feedRow(e) {
    var li = el("li", e.dismissed || e.expected ? "muted-row" : null);
    li.group = F.start(e);
    li.appendChild(el("span", "bar"));
    var when = el("span", "when");
    when.appendChild(el("time"));
    when.appendChild(el("span", "age"));
    li.appendChild(when);
    var main = el("span", "main");
    main.appendChild(who(e));
    main.appendChild(el("span", "what"));
    li.appendChild(main);
    li.appendChild(el("span", "state"));
    drawWhat(li);
    drawState(li);
    return li;
  }

  function applyMarks(feedMarks) {
    if (feedMarks) {
      marks = { raised: {}, correlated: {} };
      (feedMarks.raised || []).forEach(function (id) { marks.raised[id] = true; });
      (feedMarks.correlated || []).forEach(function (id) { marks.correlated[id] = true; });
    }
    var rows = $("feed").children;
    for (var i = 0; i < rows.length; i++) if (rows[i].group) drawState(rows[i]);
  }

  function feed() {
    return get(url("/display/data/feed", cursor ? "after=" + encodeURIComponent(cursor) : "")).then(function (data) {
      var list = $("feed");
      $("feed-state").textContent = "● " + T.receiving;
      if (firstFeed && !data.items.length) list.appendChild(el("li", "muted-row empty-row", T.no_events));
      var empty = list.querySelector(".empty-row");
      if (data.items.length && empty) list.removeChild(empty);
      for (var i = data.items.length - 1; i >= 0; i--) {
        var e = data.items[i];
        var top = list.firstChild;
        if (top && top.group && F.fits(top.group, e)) {
          F.add(top.group, e);
          drawWhat(top);
          drawState(top);
        } else list.insertBefore(feedRow(e), list.firstChild);
        if (!firstFeed && !e.actor_internal && e.country && !e.dismissed && !e.expected) {
          queue.push(e.country + "|" + (e.city || ""));
        }
      }
      while (list.children.length > 40) list.removeChild(list.lastChild);
      cursor = data.cursor || cursor;
      firstFeed = false;
    }).catch(function () { $("feed-state").textContent = ""; });
  }

  loadMap().catch(function () { /* the summary still fills the panels */ }).then(function () {
    summary();
    feed();
  });
  tick();
  startTips();
  window.setInterval(tick, 10000);
  window.setInterval(summary, SUMMARY_MS);
  window.setInterval(feed, FEED_MS);
  window.setInterval(pulse, PULSE_MS);
  // the rhythm tile can change size without the window doing so (the layout settles
  // after the first draw, or another tile appears): redraw it at its new size
  if (window.ResizeObserver) {
    var rhythmResize = null;
    new window.ResizeObserver(function () {
      window.clearTimeout(rhythmResize);
      rhythmResize = window.setTimeout(function () {
        if (lastRhythm && !$("rhythm").hasAttribute("hidden")) renderRhythm(lastRhythm);
      }, 150);
    }).observe($("rhythm"));
  }
  var resizing = null;
  window.addEventListener("resize", function () {
    window.clearTimeout(resizing);
    resizing = window.setTimeout(function () {
      if (lastMap) { if (POLAR) renderPolar(lastMap); else renderMap(lastMap); }
      if (lastRhythm && !$("rhythm").hasAttribute("hidden")) renderRhythm(lastRhythm);
      if (lastTimeline) renderTimeline(lastTimeline);
    }, 200);
  });
})();
