# Cyber Incident Archive — Australia (prototype)

A searchable history of publicly known cyber attacks and data exposures affecting Australia,
plus global landmark incidents since 1988. Visitors can filter by **year, location (incl. state),
attack type and sector**, and open any incident for a plain-English summary with an optional
**Go Deep** technical layer (root cause, attack chain, CVEs, threat actor, fix and lessons).

> All 48 seed records were checked against public sources (regulators, courts,
> company statements and major media) in December 2026 and are marked
> `review_status: "verified"`. Facts that rest only on media or researcher
> reporting carry `certainty: "reported"`. New records start as `draft`.

## Structure

```
index.html                 Single-page site (no build step)
assets/app.js              Filtering, routing, incident pages
assets/style.css           Styles (light + dark)
data/incidents.json        Incident records
data/taxonomies.json       Allowed values + display labels
schema/incident.schema.json JSON Schema for one record
docs/SCHEMA.md             Field-by-field guide and scope rules
scripts/validate.mjs       Data validator (Node, no dependencies)
```

## Run locally

```
python -m http.server 8000
```

Then open http://localhost:8000. (Opening `index.html` directly won't work because the page fetches JSON.)

## Add or edit an incident

1. Add an object to `data/incidents.json` following [docs/SCHEMA.md](docs/SCHEMA.md).
2. Run `node scripts/validate.mjs`.
3. Commit — GitHub Pages redeploys automatically.

## Next steps

- Add Wayback Machine archive links for every source
- Expand Australian coverage 2018–today using OAIC NDB reports, ASX announcements and ASD reports
- Automated ingestion pipeline (news/regulator feeds → LLM extraction → review queue)
