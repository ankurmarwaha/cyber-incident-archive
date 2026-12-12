// Validates data/incidents.json against the schema rules and taxonomies.
// No dependencies: run with `node scripts/validate.mjs`.
import { readFileSync } from "node:fs";

const root = new URL("..", import.meta.url);
const tax = JSON.parse(readFileSync(new URL("data/taxonomies.json", root), "utf8"));
const incidents = JSON.parse(readFileSync(new URL("data/incidents.json", root), "utf8"));

const errors = [];
const err = (id, msg) => errors.push(`${id}: ${msg}`);
const dateRe = /^\d{4}(-\d{2}(-\d{2})?)?$/;
const cveRe = /^CVE-\d{4}-\d{4,}$/;
const required = ["id", "title", "victim", "scope", "year", "attack_types", "sector", "victim_country", "dates", "impact", "public", "technical", "sources", "review_status"];
const ids = new Set();

const inTax = (id, group, value, field) => {
  if (!(value in tax[group])) err(id, `${field} "${value}" is not in taxonomies.${group}`);
};

for (const r of incidents) {
  const id = r.id ?? "(no id)";
  for (const f of required) if (r[f] === undefined) err(id, `missing ${f}`);
  if (ids.has(id)) err(id, "duplicate id");
  ids.add(id);
  if (!/^\d{4}-[a-z0-9-]+$/.test(id)) err(id, "id must be year-slug");
  if (Number(id.slice(0, 4)) !== r.year) err(id, `id year does not match year ${r.year}`);

  inTax(id, "scope", r.scope, "scope");
  (r.attack_types || []).forEach(v => inTax(id, "attack_type", v, "attack_types"));
  inTax(id, "sector", r.sector, "sector");
  inTax(id, "location", r.victim_country, "victim_country");
  (r.countries_affected || []).forEach(v => inTax(id, "location", v, "countries_affected"));
  (r.au_states || []).forEach(v => inTax(id, "au_state", v, "au_states"));
  if (r.scope === "australia" && !(r.au_states || []).length) err(id, "Australian incident needs au_states");

  for (const [k, v] of Object.entries(r.dates || {})) if (v !== null && !dateRe.test(v)) err(id, `dates.${k} bad format "${v}"`);
  inTax(id, "impact_band", r.impact?.impact_band, "impact.impact_band");
  if (!r.public?.summary) err(id, "public.summary required");

  const t = r.technical || {};
  if (!t.root_cause) err(id, "technical.root_cause required");
  else {
    inTax(id, "root_cause", t.root_cause.value, "root_cause.value");
    inTax(id, "certainty", t.root_cause.certainty, "root_cause.certainty");
  }
  (t.cves || []).forEach(c => { if (!cveRe.test(c)) err(id, `bad CVE "${c}"`); });
  if (t.threat_actor) inTax(id, "certainty", t.threat_actor.certainty, "threat_actor.certainty");
  for (const f of ["dwell_time", "detection", "fix_response"]) if (t[f]) inTax(id, "certainty", t[f].certainty, `${f}.certainty`);

  if (!(r.sources || []).length) err(id, "at least one source required");
  if (!["draft", "verified"].includes(r.review_status)) err(id, "review_status must be draft or verified");
}

if (errors.length) {
  console.error(`✗ ${errors.length} problem(s):\n` + errors.map(e => "  - " + e).join("\n"));
  process.exit(1);
}
const au = incidents.filter(r => r.scope === "australia").length;
console.log(`✓ ${incidents.length} incidents valid (${au} Australian, ${incidents.length - au} global landmarks)`);
