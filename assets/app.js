(() => {
  "use strict";
  const app = document.getElementById("app");
  let DATA = [], TAX = {};

  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const label = (group, key) => (TAX[group] && TAX[group][key]) || key;
  const fmtNum = n => n == null ? null : n >= 1e9 ? (n / 1e9).toFixed(n % 1e9 ? 1 : 0) + " billion" : n >= 1e6 ? (n / 1e6).toFixed(n % 1e6 ? 1 : 0) + " million" : n.toLocaleString("en-AU");
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const fmtDate = d => {
    if (!d) return null;
    const [y, m, day] = d.split("-");
    return [day && Number(day), m && MONTHS[Number(m) - 1], y].filter(Boolean).join(" ");
  };
  const isAustralian = r => r.victim_country === "AU" || (r.countries_affected || []).includes("AU");

  // ---------- Filters (kept in the URL hash so views can be shared) ----------
  const DEFAULTS = { q: "", year: "", loc: "", type: "", sector: "", global: "1", accidental: "1", sort: "newest" };
  function readState() {
    const qs = location.hash.split("?")[1] || "";
    const p = new URLSearchParams(qs);
    const s = { ...DEFAULTS };
    for (const k of Object.keys(DEFAULTS)) if (p.has(k)) s[k] = p.get(k);
    return s;
  }
  function writeState(s) {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(s)) if (v !== DEFAULTS[k]) p.set(k, v);
    const str = p.toString();
    history.replaceState(null, "", "#/" + (str ? "?" + str : ""));
  }

  function matches(r, s, ignore = "") {
    if (s.global !== "1" && r.scope === "global_landmark") return false;
    if (s.accidental !== "1" && r.attack_types.includes("accidental_exposure")) return false;
    if (ignore !== "year" && s.year && String(r.year) !== s.year) return false;
    if (ignore !== "type" && s.type && !r.attack_types.includes(s.type)) return false;
    if (ignore !== "sector" && s.sector && r.sector !== s.sector) return false;
    if (ignore !== "loc" && s.loc) {
      if (s.loc === "AU" && !isAustralian(r)) return false;
      if (s.loc === "INTL" && r.victim_country === "AU") return false;
      if (s.loc.startsWith("AU-")) {
        const st = s.loc.slice(3), states = r.au_states || [];
        if (!states.includes(st) && !states.includes("NATIONAL")) return false;
      }
    }
    if (s.q) {
      const hay = [r.title, r.victim, r.public.summary, r.technical.threat_actor?.name, ...(r.technical.cves || []), ...(r.technical.malware || [])].join(" ").toLowerCase();
      if (!s.q.toLowerCase().split(/\s+/).every(w => hay.includes(w))) return false;
    }
    return true;
  }

  function countBy(rows, fn) {
    const m = new Map();
    rows.forEach(r => [].concat(fn(r)).forEach(k => m.set(k, (m.get(k) || 0) + 1)));
    return m;
  }

  function options(entries, selected, allLabel) {
    return `<option value="">${esc(allLabel)}</option>` + entries.map(([v, t, n]) =>
      `<option value="${esc(v)}"${v === selected ? " selected" : ""}${n === 0 && v !== selected ? " disabled" : ""}>${esc(t)}${n != null ? ` (${n})` : ""}</option>`).join("");
  }

  function renderList() {
    const s = readState();
    const results = DATA.filter(r => matches(r, s));
    const sorters = {
      newest: (a, b) => b.year - a.year || a.title.localeCompare(b.title),
      oldest: (a, b) => a.year - b.year || a.title.localeCompare(b.title),
      people: (a, b) => (b.impact.people_affected || 0) - (a.impact.people_affected || 0)
    };
    results.sort(sorters[s.sort] || sorters.newest);

    // Facet counts: each facet counts results with all *other* filters applied.
    const yearCounts = countBy(DATA.filter(r => matches(r, s, "year")), r => String(r.year));
    const typeCounts = countBy(DATA.filter(r => matches(r, s, "type")), r => r.attack_types);
    const sectorCounts = countBy(DATA.filter(r => matches(r, s, "sector")), r => r.sector);
    const locRows = DATA.filter(r => matches(r, s, "loc"));
    const years = [...new Set(DATA.map(r => r.year))].sort((a, b) => b - a);

    const locOpts = [["AU", "Australia (all)", locRows.filter(isAustralian).length]]
      .concat(Object.entries(TAX.au_state).filter(([k]) => k !== "NATIONAL").map(([k, v]) =>
        ["AU-" + k, "— " + v, locRows.filter(r => (r.au_states || []).some(x => x === k || x === "NATIONAL")).length]))
      .concat([["INTL", "Outside Australia", locRows.filter(r => r.victim_country !== "AU").length]]);

    app.innerHTML = `
      <form class="filters" id="filters" role="search" onsubmit="return false">
        <label class="search">Search
          <input type="search" name="q" value="${esc(s.q)}" placeholder="Organisation, threat actor, CVE, malware…" autocomplete="off">
        </label>
        <label>Year
          <select name="year">${options(years.map(y => [String(y), String(y), yearCounts.get(String(y)) || 0]), s.year, "All years")}</select>
        </label>
        <label>Location
          <select name="loc">${options(locOpts, s.loc, "All locations")}</select>
        </label>
        <label>Attack type
          <select name="type">${options(Object.entries(TAX.attack_type).map(([k, v]) => [k, v, typeCounts.get(k) || 0]), s.type, "All types")}</select>
        </label>
        <label>Sector
          <select name="sector">${options(Object.entries(TAX.sector).map(([k, v]) => [k, v, sectorCounts.get(k) || 0]), s.sector, "All sectors")}</select>
        </label>
        <div class="toggles">
          <label><input type="checkbox" name="global"${s.global === "1" ? " checked" : ""}> Include global landmarks</label>
          <label><input type="checkbox" name="accidental"${s.accidental === "1" ? " checked" : ""}> Include accidental exposures</label>
          <button type="button" id="reset">Clear filters</button>
        </div>
      </form>
      <div class="year-strip" aria-label="Jump to year">
        ${years.slice().reverse().filter(y => yearCounts.get(String(y))).map(y =>
          `<button type="button" data-year="${y}" aria-pressed="${String(y) === s.year}">${y}<small>${yearCounts.get(String(y))}</small></button>`).join("")}
      </div>
      <div class="result-bar">
        <span>${results.length} incident${results.length === 1 ? "" : "s"}${s.loc.startsWith("AU-") ? " · state filter includes national incidents" : ""}</span>
        <label>Sort <select id="sort">
          <option value="newest"${s.sort === "newest" ? " selected" : ""}>Newest first</option>
          <option value="oldest"${s.sort === "oldest" ? " selected" : ""}>Oldest first</option>
          <option value="people"${s.sort === "people" ? " selected" : ""}>Most people affected</option>
        </select></label>
      </div>
      ${results.length ? `<div class="cards">${results.map(card).join("")}</div>` : `<div class="empty">No incidents match these filters.</div>`}`;

    const form = document.getElementById("filters");
    const update = () => {
      const fd = new FormData(form);
      const next = { ...readState() };
      for (const k of ["q", "year", "loc", "type", "sector"]) next[k] = fd.get(k) || "";
      next.global = fd.get("global") ? "1" : "0";
      next.accidental = fd.get("accidental") ? "1" : "0";
      writeState(next); renderList();
    };
    form.addEventListener("change", e => { if (e.target.name !== "q") update(); });
    let t; form.q.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => { update(); const i = document.querySelector('input[name="q"]'); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }, 250); });
    document.getElementById("reset").onclick = () => { writeState(DEFAULTS); renderList(); };
    document.getElementById("sort").onchange = e => { writeState({ ...readState(), sort: e.target.value }); renderList(); };
    document.querySelectorAll(".year-strip button").forEach(b => b.onclick = () => {
      const st = readState(); st.year = st.year === b.dataset.year ? "" : b.dataset.year; writeState(st); renderList();
    });
  }

  function card(r) {
    const people = fmtNum(r.impact.people_affected);
    const place = r.victim_country === "AU" ? "Australia" + (r.au_states?.length && !r.au_states.includes("NATIONAL") ? " · " + r.au_states.join(", ") : "") : label("location", r.victim_country);
    return `<a class="card" href="#/incident/${esc(r.id)}">
      <div class="meta"><strong>${r.year}</strong><span>${esc(place)}</span><span>${esc(label("sector", r.sector))}</span>${people ? `<span>${esc(people)} people</span>` : ""}</div>
      <h3>${esc(r.title)}</h3>
      <div class="chips">
        ${r.attack_types.map(t => `<span class="chip${t === "accidental_exposure" ? " accidental" : ""}">${esc(label("attack_type", t))}</span>`).join("")}
        ${r.scope === "global_landmark" ? `<span class="chip global">Global landmark</span>` : ""}
      </div>
      <p>${esc(r.public.summary)}</p>
    </a>`;
  }

  // ---------- Incident page ----------
  const badge = c => c ? `<span class="badge ${esc(c)}">${esc(label("certainty", c))}</span>` : "";
  const nd = `<span class="nd">Not publicly disclosed</span>`;
  const fact = f => f && f.detail ? `<p>${esc(f.detail)} ${badge(f.certainty)}</p>` : `<p>${nd}</p>`;
  const attackLink = id => {
    if (!id) return "";
    const path = id.replace(".", "/");
    return ` <a href="https://attack.mitre.org/techniques/${esc(path)}/" target="_blank" rel="noopener"><code>${esc(id)}</code></a>`;
  };

  function renderIncident(id) {
    const r = DATA.find(x => x.id === id);
    if (!r) { app.innerHTML = `<a class="back" href="#/">← All incidents</a><div class="empty">Incident not found.</div>`; return; }
    const t = r.technical, p = r.public;
    const dates = ["occurred", "discovered", "disclosed"].map(k => [k, fmtDate(r.dates[k])]);
    const people = fmtNum(r.impact.people_affected);
    const place = [label("location", r.victim_country), ...(r.au_states || []).filter(s => s !== "NATIONAL")].join(" · ");

    app.innerHTML = `
      <a class="back" href="#/" id="back">← All incidents</a>
      <article class="incident">
        <div class="chips">
          ${r.attack_types.map(x => `<span class="chip${x === "accidental_exposure" ? " accidental" : ""}">${esc(label("attack_type", x))}</span>`).join("")}
          ${r.scope === "global_landmark" ? `<span class="chip global">Global landmark</span>` : ""}
          ${r.review_status === "draft" ? `<span class="chip accidental">Draft — sources not yet verified</span>` : ""}
        </div>
        <h1>${esc(r.title)}</h1>
        <dl class="facts">
          <div><dt>Victim</dt><dd>${esc(r.victim)}</dd></div>
          <div><dt>Location</dt><dd>${esc(place)}</dd></div>
          <div><dt>Sector</dt><dd>${esc(label("sector", r.sector))}</dd></div>
          <div><dt>People affected</dt><dd>${people ? esc(people) : esc(label("impact_band", r.impact.impact_band))}</dd></div>
          ${dates.map(([k, v]) => `<div><dt>${k[0].toUpperCase() + k.slice(1)}</dt><dd>${v ? esc(v) : `<span class="nd">Unknown</span>`}</dd></div>`).join("")}
        </dl>

        <section class="section">
          <h2>What happened</h2>
          <p>${esc(p.summary)}</p>
          ${r.impact.description ? `<h3>Impact</h3><p>${esc(r.impact.description)}</p>` : ""}
          ${r.impact.data_types?.length ? `<h3>Data involved</h3><p>${r.impact.data_types.map(esc).join(" · ")}</p>` : ""}
          ${p.what_it_means ? `<h3>What it means for you</h3><p>${esc(p.what_it_means)}</p>` : ""}
          ${p.outcome ? `<h3>What happened next</h3><p>${esc(p.outcome)}</p>` : ""}
        </section>

        <details class="section deep" id="deep">
          <summary>Go Deep <small>Technical details for security professionals</small></summary>
          <p class="legend">Each fact is marked ${badge("known")} ${badge("reported")} or shown as <span class="nd">not publicly disclosed</span>.</p>

          <h3>Root cause</h3>
          <p><strong>${esc(label("root_cause", t.root_cause.value))}</strong> ${badge(t.root_cause.certainty)}</p>
          ${t.root_cause.detail ? `<p>${esc(t.root_cause.detail)}</p>` : ""}

          <h3>Attack chain</h3>
          ${t.attack_chain?.length ? `<ol class="chain">${t.attack_chain.map(s => `<li>${esc(s.step)}${attackLink(s.attack_technique)}</li>`).join("")}</ol>` : `<p>${nd}</p>`}

          <h3>Vulnerabilities exploited</h3>
          ${t.cves?.length ? `<p>${t.cves.map(c => `<a href="https://nvd.nist.gov/vuln/detail/${esc(c)}" target="_blank" rel="noopener"><code>${esc(c)}</code></a>`).join(" ")}</p>` : `<p>${nd}</p>`}

          <h3>Threat actor</h3>
          ${t.threat_actor ? `<p><strong>${esc(t.threat_actor.name)}</strong> ${badge(t.threat_actor.certainty)}</p>${t.threat_actor.attributed_by ? `<p>Attributed by: ${esc(t.threat_actor.attributed_by)}</p>` : ""}` : `<p>${nd}</p>`}

          <h3>Malware / tools</h3>
          ${t.malware?.length ? `<p>${t.malware.map(esc).join(" · ")}</p>` : `<p>${nd}</p>`}

          <h3>Dwell time</h3>${fact(t.dwell_time)}
          <h3>How it was detected</h3>${fact(t.detection)}
          <h3>Fix and response</h3>${fact(t.fix_response)}

          <h3>Lessons / controls that would have helped</h3>
          ${t.lessons?.length ? `<ul>${t.lessons.map(l => `<li>${esc(l)}</li>`).join("")}</ul>` : `<p>${nd}</p>`}
        </details>

        <section class="section">
          <h2>Sources</h2>
          <ul class="sources">${r.sources.map(s => `<li>${s.url ? `<a href="${esc(s.url)}" target="_blank" rel="noopener">${esc(s.title)}</a>` : esc(s.title)} — ${esc(s.publisher)}${s.date ? `, ${esc(fmtDate(s.date))}` : ""}${s.url ? "" : ` <span class="nd">(link to be added)</span>`}</li>`).join("")}</ul>
          <p class="legend">Record ${esc(r.id)} · last updated ${esc(fmtDate(r.last_updated))}</p>
        </section>
      </article>`;
    document.getElementById("back").onclick = e => { if (history.length > 1 && sessionStorage.getItem("cia-from-list")) { e.preventDefault(); history.back(); } };
    window.scrollTo(0, 0);
  }

  // ---------- Router ----------
  function route() {
    const h = location.hash || "#/";
    const m = h.match(/^#\/incident\/([\w-]+)/);
    if (m) { renderIncident(m[1]); }
    else { sessionStorage.setItem("cia-from-list", "1"); renderList(); }
    document.title = (m ? (DATA.find(x => x.id === m[1])?.title + " — ") : "") + "Cyber Incident Archive — Australia";
  }

  Promise.all([fetch("data/incidents.json").then(r => r.json()), fetch("data/taxonomies.json").then(r => r.json())])
    .then(([d, t]) => { DATA = d; TAX = t; window.addEventListener("hashchange", route); route(); })
    .catch(err => { app.innerHTML = `<div class="empty">Could not load data (${esc(err.message)}). If you opened the file directly, run a local web server instead.</div>`; });
})();
