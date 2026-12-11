# CertCadence

`CertCadence` is a GenLayer Intelligent Contract that verifies whether an automated TLS certificate order and renewal schedule satisfies a Certificate Authority's published ACME profile rules before a DePIN node registry, ingress operator bond, or infrastructure SLA commits to that configuration.

Certificate Authorities publish profile rules in human-readable web documentation rather than on-chain feeds, and WebPKI lifetimes are shrinking from 90-day certificates (`classic`) to 45-day (`tlsserver`) and 160-hour (`shortlived`) profiles while legacy profiles such as `tlsclient` are retired. `CertCadence` uses GenLayer validator consensus to extract grounded profile constraints from official HTTPS documentation and then runs deterministic integer schedule math to issue an immutable audit record.

## Why GenLayer

An EVM contract cannot read a Certificate Authority's documentation page or tell whether a named ACME profile is active, retired, restricted to `DNS` identifiers, or open to `IP` certificates. Conversely, asking a single LLM whether a rotation cron schedule is "safe" risks arithmetic mistakes on safety lead buffers, missed Subject Alternative Name (`SAN`) caps, or invented certificate lifetimes.

`CertCadence` splits those tasks cleanly:

1. **Consensus extraction and quote grounding (`gl.vm.run_nondet`)**: Leader and validator nodes fetch the registered public HTTPS documentation URL via `gl.nondet.web.get`, strip `<script>`, `<style>`, `<noscript>`, `<svg>`, and HTML comments, extract `(status, validity_value, validity_unit, max_names, supports_dns, supports_ip)` plus a verbatim `quote`, and deterministically verify that the quote appears in the stripped page text with the standalone numeric lifetime and unit (or an explicit retirement phrase when `RETIRED`).
2. **Deterministic rotation math (outside `run_nondet`)**: Pure Python converts RFC 5280 certificate lifetimes into exact hours, computes ceiling safety lead buffers and annual rotation counts, checks identifier and `SAN` bounds, and records one of six verdicts (`SAFE`, `CADENCE_UNSAFE`, `SAN_OVERFLOW`, `IDENTIFIER_UNSUPPORTED`, `PROFILE_RETIRED`, or `UNCLEAR`).

## Consensus and Custom Validator Design

Inside `_verify_published_profile`, the custom `validator_fn` enforces factual equivalence rather than format-only checks:

- **Error taxonomy and leader rotation**: If the leader fails with `[LLM_ERROR]` (non-JSON output), the validator returns `False` to rotate the leader. If the leader raises `[TRANSIENT]` (network failure, HTTP 429, or HTTP 5xx) or `[EXTERNAL]` (other non-200 HTTP responses), the validator performs its own fetch and agrees only when it hits the same error class.
- **Independent quote and number verification**: Before comparing extracted fields, the validator re-runs `_verify_extraction` on the leader's payload against the validator's own freshly fetched page text. Forged quotes, numbers planted inside `<script>` blocks, substring collisions (`16` inside `160`), ungrounded `max_names` caps, or retirement claims lacking a retirement phrase fail closed to `UNCLEAR` or return `False`.
- **Six-field fact equivalence with span tolerance**: Validators run their own extraction and require exact equality across all six structured fields `(status, validity_value, validity_unit, max_names, supports_dns, supports_ip)`, while allowing two honest models to quote slightly different valid sentence or table spans from the same page.

## Deterministic Schedule Formulas and Verdicts

For an `ACTIVE` profile, pure Python evaluates the operator's planned parameters `(identifier_type, san_count, renewal_every_hours, min_lead_pct)`:

- `validity_hours = validity_value * 24` when `validity_unit == "DAYS"`, or `validity_value` when `validity_unit == "HOURS"`
- `required_lead_hours = ceil(validity_hours * min_lead_pct / 100)` computed in integer arithmetic as `(validity_hours * min_lead_pct + 99) // 100`
- `max_renewal_hours = validity_hours - required_lead_hours`
- `annual_renewals = ceil(8760 / renewal_every_hours)` computed as `(8760 + renewal_every_hours - 1) // renewal_every_hours`

Verdict priority order:

1. `UNCLEAR`: The profile could not be grounded unambiguously on the documentation page.
2. `PROFILE_RETIRED`: The documentation explicitly marks the profile as retired, deprecated, or no longer available.
3. `IDENTIFIER_UNSUPPORTED`: The requested `identifier_type` (`DNS` or `IP`) is not permitted by the profile.
4. `SAN_OVERFLOW`: `max_names > 0` and `san_count > max_names`.
5. `CADENCE_UNSAFE`: `renewal_every_hours > max_renewal_hours`, leaving less lead time before expiry than `min_lead_pct` requires (`shortfall_hours = renewal_every_hours - max_renewal_hours`).
6. `SAFE`: All profile constraints and renewal lead-time margins hold (`slack_hours = max_renewal_hours - renewal_every_hours`).

`is_schedule_safe(audit_id)` returns `True` if and only if the stored audit verdict is `SAFE`.

## Contract Interface

Source file: [`contracts/certcadence.py`](contracts/certcadence.py) (`# v0.4.0`)

### Write Methods

- `register_authority(authority_id: str, ca_name: str, docs_url: str) -> str`
  Registers an immutable CA slug (`[a-z0-9][a-z0-9_-]{1,39}`) mapped to a human-readable CA name and a validated public `https://` documentation URL.
- `audit_schedule(authority_id: str, profile_name: str, identifier_type: str, san_count: int, renewal_every_hours: int, min_lead_pct: int) -> int`
  Fetches the registered CA documentation under validator consensus, evaluates `(identifier_type, san_count, renewal_every_hours, min_lead_pct)` with bounds `san_count` in `1..1000`, `renewal_every_hours` in `1..8760`, and `min_lead_pct` in `5..80`, stores the JSON audit record, and returns `audit_id`.

### View Methods

- `get_authority(authority_id: str) -> str`: Returns the JSON authority record or `""` if unknown.
- `get_authority_count() -> int`: Total registered Certificate Authorities.
- `get_audit(audit_id: int) -> str`: Returns the full JSON audit record or `""` if out of range.
- `get_audit_count() -> int`: Total stored schedule audits.
- `is_schedule_safe(audit_id: int) -> bool`: Boolean gate (`True` only when `verdict == "SAFE"`).
- `policy_spec() -> str`: Returns the JSON specification of verdicts, units, formulas, and input bounds.

## Repository Layout

```text
contracts/certcadence.py            # GenVM v0.4.0 Intelligent Contract
tests/direct/test_certcadence.py    # 21 Direct Mode unit and consensus tests
evidence/studio_deployment.json     # Verified live GenLayer Studio (Studionet) evidence
requirements.txt                    # Pinned test, lint, and typecheck dependencies
```

## Local Verification (Simulated / Direct Mode)

All local checks below run offline with `genvm-linter` and `genlayer-test` Direct Mode mocks (reported separately from the live Studio deployment below):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 1. GenVM v0.4 AST + SDK lint and Pyright typecheck
genvm-lint check contracts/certcadence.py
genvm-lint typecheck contracts/certcadence.py

# 2. Run all 21 Direct Mode tests
GENVM_VERSION=v0.6.0-rc19 pytest tests/direct -v
```

Local test coverage (`21 passed`) includes:

- `SAFE` audits for both day-denominated (`tlsserver`, `45 days` = `1080 hours`, `DNS`) and hour-denominated (`shortlived`, `160 hours`, `IP`) profiles.
- `CADENCE_UNSAFE`, `IDENTIFIER_UNSUPPORTED`, `SAN_OVERFLOW`, and `PROFILE_RETIRED` deterministic verdicts.
- Retirement anti-hallucination check: a `RETIRED` claim without an explicit retirement phrase in the verbatim quote resolves to `UNCLEAR`.
- Validator acceptance across different valid quote spans and rejection on divergent profile facts or forged leader quotes.
- Substring integer collisions (`16` vs `160`), unit mismatches (`DAYS` vs `HOURS`), ungrounded `max_names`, `<script>` injection stripping, empty HTML shells, long-page keyword excerpt selection, HTTP `503`/`404` reverts, `[LLM_ERROR]` leader rotation, authority immutability, and URL hygiene.

## Live GenLayer Studio Evidence (Studionet)

`CertCadence` was deployed and tested live on **GenLayer Studio (`Studionet`, Chain ID `61999`)** against Let's Encrypt's live ACME profile documentation (`https://letsencrypt.org/docs/profiles/`). Complete on-chain readbacks are saved in [`evidence/studio_deployment.json`](evidence/studio_deployment.json).

- **Contract Address**: [`0x0f93D49279286AcaaDF49129F842658AfA1a983c`](https://explorer-studio.genlayer.com/address/0x0f93D49279286AcaaDF49129F842658AfA1a983c)
- **Deployer**: `0x1C95Ba0bC5EccCe362eaEb8aD5aD5F60B9604d4f`

| Step | Call | Transaction Hash | Status / Consensus |
| :--- | :--- | :--- | :--- |
| 1. Deploy | Deploy `CertCadence` | [`0x76e1cbb8...988d3632`](https://explorer-studio.genlayer.com/tx/0x76e1cbb8daff3c2146571cfe7db2e7ae4c93f29d35a33c76246835c1988d3632) | `FINALIZED` / `MAJORITY_AGREE` |
| 2. Register | `register_authority("letsencrypt", "Let's Encrypt", "https://letsencrypt.org/docs/profiles/")` | [`0xd0a7fc70...eada748`](https://explorer-studio.genlayer.com/tx/0xd0a7fc70cedf6a68a8be29875e6e0114ac98cac8004c76ec0ccae5b53eada748) | `FINALIZED` / `MAJORITY_AGREE` |
| 3. Audit #0 (`SAFE`) | `audit_schedule("letsencrypt", "tlsserver", "DNS", 10, 480, 34)` | [`0x3e09af2b...ba46b73`](https://explorer-studio.genlayer.com/tx/0x3e09af2b6ae471a7de91dbaaf400e679925c5dc6a4cfbc21bd070c1c0ba46b73) | `FINALIZED` / `MAJORITY_AGREE` |
| 4. Audit #1 (`CADENCE_UNSAFE`) | `audit_schedule("letsencrypt", "shortlived", "IP", 2, 120, 35)` | [`0xd5ecc3a4...327e375`](https://explorer-studio.genlayer.com/tx/0xd5ecc3a4752b5102a4163019ecde606e9835fc9536b35fb6dda9847ee327e375) | `FINALIZED` / `MAJORITY_AGREE` |

Summary of live on-chain audits read back from `0x0f93D49279286AcaaDF49129F842658AfA1a983c`:

- **Audit `0` (`tlsserver`)**: `verdict = "SAFE"`, `validity = 45 DAYS` (`1080 hours`), `max_names = 25`, `supports_dns = true`, `supports_ip = false`, `max_renewal_hours = 712`, `slack_hours = 232`, `annual_renewals = 19`, `is_schedule_safe(0) == True`.
- **Audit `1` (`shortlived`)**: `verdict = "CADENCE_UNSAFE"`, `validity = 160 HOURS`, `max_names = 25`, `supports_dns = true`, `supports_ip = true`, `max_renewal_hours = 104`, `shortfall_hours = 16`, `annual_renewals = 73`, `is_schedule_safe(1) == False`.

## Known Limitations

- **Static HTML documentation only**: `CertCadence` retrieves pages with `gl.nondet.web.get`. Documentation sites rendered purely client-side in JavaScript or gated by challenge pages revert on non-200 HTTP status or resolve to `UNCLEAR`.
- **Published profile policy vs live TLS handshake state**: An audit checks whether a planned certificate order and rotation interval conforms to the CA's published profile documentation; it does not connect to an operator's private ACME account or inspect live X.509 certificates served on port 443.
- **ACME issuance rate limits are out of scope**: `annual_renewals` reports how many renewals per year the schedule implies, but CA-specific weekly duplicate-certificate rate limits are separate from profile lifetime specifications.
- **Single-span quote grounding**: The supporting quote (`10..360` chars) must appear verbatim in the stripped page text and contain both the numeric lifetime and its time unit; scattered multi-table specifications without a contiguous lifetime span fail closed to `UNCLEAR`.

## License

MIT
