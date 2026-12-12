# Incident data schema

Every incident is one JSON object in `data/incidents.json`. The formal definition is in
[`schema/incident.schema.json`](../schema/incident.schema.json); allowed values for every
categorised field live in [`data/taxonomies.json`](../data/taxonomies.json).

Run `node scripts/validate.mjs` after any change to the data.

## Scope rules

| Rule | Decision |
|---|---|
| Geography | Australia first: every publicly reported, named incident from 2018 on; notable ones before 2018. Plus global landmark incidents. |
| Time range | 1988 to today |
| Inclusion | Publicly reported by a credible source, with an identifiable victim organisation or a named campaign/outbreak |
| Accidental exposures | Included, tagged `accidental_exposure` so visitors can hide them |
| Excluded | Scams on individuals with no organisational victim; uncorroborated hacker claims; vulnerabilities never exploited |
| Attribution | We never attribute ourselves — we record who made the claim (`attributed_by`) and how solid it is (`certainty`) |

## Fields

### Identity and filters (Level 0 — drives slicing)

| Field | Type | Notes |
|---|---|---|
| `id` | string | `year-slug`, e.g. `2022-medibank`. Year must equal `year`. |
| `title` | string | Short headline name |
| `victim` | string | Organisation, or campaign/malware name for outbreaks |
| `scope` | enum | `australia` or `global_landmark` |
| `year` | int | Year it happened (fall back to year disclosed) |
| `attack_types` | enum[] | One or more of `taxonomies.attack_type` |
| `sector` | enum | `taxonomies.sector` |
| `victim_country` | enum | Where the victim is headquartered |
| `au_states` | enum[] | Australian incidents: state(s), or `NATIONAL` |
| `countries_affected` | enum[] | Where affected people/systems are — lets a foreign breach show up under Australia |
| `dates.occurred / discovered / disclosed` | partial date | `YYYY`, `YYYY-MM` or `YYYY-MM-DD`; `null` if unknown |
| `impact.people_affected` | int \| null | Best public figure |
| `impact.impact_band` | enum | For filtering when exact numbers are missing |
| `impact.data_types` | string[] | Kinds of data exposed |

### Level 1 — public view (`public`)

| Field | Notes |
|---|---|
| `summary` | 2–3 plain-English sentences. Required. |
| `what_it_means` | Practical advice / why an ordinary person should care |
| `outcome` | Fines, lawsuits, sanctions, arrests, business consequences |

### Level 2 — Go Deep (`technical`)

| Field | Notes |
|---|---|
| `root_cause.value` | `taxonomies.root_cause` — required (use `unknown` if not disclosed) |
| `root_cause.detail` | Specifics |
| `attack_chain[]` | Ordered steps, each with optional MITRE ATT&CK ID |
| `cves[]` | Only CVEs confirmed exploited; reported-only ones go in `root_cause.detail` |
| `threat_actor` | `name`, `attributed_by`, `certainty` |
| `malware[]` | Malware families / tools |
| `dwell_time`, `detection`, `fix_response` | `{ detail, certainty }` |
| `lessons[]` | Controls that would have prevented or limited it |

### Certainty

Every technical fact carries one of:

- `known` — stated by the victim, a regulator, a court or government, or a detailed primary report
- `reported` — credible media or vendor reporting, not confirmed
- `not_disclosed` — nothing public (the site shows "Not publicly disclosed")

### Sources and review

| Field | Notes |
|---|---|
| `sources[]` | `publisher`, `title`, `date`, `url`, `archive_url`. At least one required. |
| `review_status` | `draft` until each claim has been checked against a linked source, then `verified` |
| `last_updated` | Date the record was last edited |
