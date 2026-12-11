# v0.4.0
# { "Depends": "py-genlayer:kzybg95x1gn21dw72m7hyg0maaap04n4nx55j9yt6fkdqxtz6bz0" }

import html
import json
import re
from urllib.parse import urlsplit

import genlayer as gl
from genlayer.storage import TreeMap
from genlayer.types import u256

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,39}$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

MAX_RAW_HTML_BYTES = 350_000
MAX_EXCERPT_CHARS = 14_000
MIN_PAGE_TEXT_CHARS = 40
MIN_QUOTE_CHARS = 10
MAX_QUOTE_CHARS = 360

MAX_SAN_COUNT = 1_000
MAX_RENEWAL_HOURS = 8_760
MIN_LEAD_PCT = 5
MAX_LEAD_PCT = 80
HOURS_PER_YEAR = 8_760

IDENTIFIER_ALIASES = {
    "DNS": "DNS",
    "DNSNAME": "DNS",
    "DOMAIN": "DNS",
    "FQDN": "DNS",
    "IP": "IP",
    "IPADDRESS": "IP",
    "IP_ADDRESS": "IP",
    "IPV4": "IP",
    "IPV6": "IP",
}

UNIT_ALIASES = {
    "DAY": "DAYS",
    "DAYS": "DAYS",
    "D": "DAYS",
    "HOUR": "HOURS",
    "HOURS": "HOURS",
    "HR": "HOURS",
    "HRS": "HOURS",
    "H": "HOURS",
    "NONE": "NONE",
    "": "NONE",
}

UNIT_KEYWORDS = {
    "DAYS": ("day", "days"),
    "HOURS": ("hour", "hours", "hr", "hrs"),
}

RETIRED_PHRASES = (
    "no longer available",
    "not available",
    "retired",
    "deprecated",
    "discontinued",
    "removed",
    "sunset",
    "ended",
)


def _norm_text(text: str) -> str:
    cleaned = (
        text.replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u00a0", " ")
    )
    return re.sub(r"\s+", " ", cleaned).strip()


def _canonical_slug(raw_slug: str) -> str:
    slug = raw_slug.strip().lower()
    if not SLUG_RE.match(slug):
        raise gl.vm.UserError(
            "Invalid authority_id: expected 2..40 chars matching [a-z0-9][a-z0-9_-]*"
        )
    return slug


def _validate_label(value: str, field_name: str, max_len: int = 64) -> str:
    cleaned = _norm_text(value)
    if not cleaned or len(cleaned) > max_len:
        raise gl.vm.UserError(f"Invalid {field_name}: must be 1..{max_len} characters")
    if any(ord(ch) < 32 or ord(ch) > 126 for ch in cleaned):
        raise gl.vm.UserError(f"Invalid {field_name}: printable ASCII required")
    return cleaned


def _validate_https_url(raw_url: str) -> str:
    url = raw_url.strip()
    if not url or len(url) > 512 or any(ch.isspace() for ch in url):
        raise gl.vm.UserError("docs_url must be a valid public HTTPS URL")

    parsed = urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise gl.vm.UserError("docs_url must be a valid public HTTPS URL")
    if parsed.username or parsed.password or parsed.fragment:
        raise gl.vm.UserError("docs_url must be a valid public HTTPS URL")

    try:
        port = parsed.port
    except ValueError:
        raise gl.vm.UserError("docs_url must be a valid public HTTPS URL")
    if port is not None and port != 443:
        raise gl.vm.UserError("docs_url must be a valid public HTTPS URL")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or "." not in host or ":" in host:
        raise gl.vm.UserError("docs_url must be a valid public HTTPS URL")
    if host == "localhost" or host.endswith(
        (".local", ".internal", ".localhost", ".lan", ".home", ".arpa")
    ):
        raise gl.vm.UserError("docs_url must be a valid public HTTPS URL")
    if IPV4_RE.match(host):
        raise gl.vm.UserError("docs_url must be a valid public HTTPS URL")

    return url


def _canonical_identifier(raw_identifier: str) -> str:
    key = raw_identifier.strip().upper().replace("-", "_")
    mapped = IDENTIFIER_ALIASES.get(key)
    if mapped is None:
        raise gl.vm.UserError("Unsupported identifier_type: expected DNS or IP")
    return mapped


def _html_to_text(raw_html: str) -> str:
    without_comments = re.sub(r"<!--.*?-->", " ", raw_html, flags=re.S)
    without_scripts = re.sub(
        r"<(script|style|noscript|svg)\b[^>]*>.*?</\1>",
        " ",
        without_comments,
        flags=re.I | re.S,
    )
    without_tags = re.sub(r"<[^>]+>", " ", without_scripts)
    unescaped = html.unescape(without_tags)
    return _norm_text(unescaped)


def _select_relevant_excerpt(page_text: str, profile_name: str) -> str:
    if len(page_text) <= MAX_EXCERPT_CHARS:
        return page_text

    lower_text = page_text.lower()
    profile_tokens = [
        tok
        for tok in re.split(r"[^a-z0-9]+", profile_name.lower())
        if len(tok) >= 2
    ]
    domain_terms = [
        "validity",
        "max names",
        "subject alternative",
        "identifier",
        "days",
        "hours",
        "profile",
        "no longer available",
        "deprecated",
        "retired",
    ]

    window_size = 1_800
    step = 900
    scored_windows: list[tuple[int, int]] = []
    pos = 0
    while pos < len(page_text):
        chunk = lower_text[pos : pos + window_size]
        score = 0
        for tok in profile_tokens:
            if tok in chunk:
                score += 6
        for term in domain_terms:
            if term in chunk:
                score += 2
        if re.search(r"\b\d+\s*(?:days?|hours?|hrs?)\b", chunk):
            score += 4
        scored_windows.append((score, pos))
        pos += step

    scored_windows.sort(key=lambda item: (-item[0], item[1]))
    chosen_ranges: list[tuple[int, int]] = [(0, min(2_200, len(page_text)))]
    total_chars = chosen_ranges[0][1] - chosen_ranges[0][0]

    for score, start in scored_windows:
        if score <= 0 or total_chars >= MAX_EXCERPT_CHARS - 400:
            break
        end = min(len(page_text), start + window_size)
        chosen_ranges.append((start, end))
        total_chars += end - start

    chosen_ranges.sort()
    merged: list[tuple[int, int]] = []
    for start, end in chosen_ranges:
        if merged and start <= merged[-1][1] + 80:
            prev_s, prev_e = merged[-1]
            merged[-1] = (prev_s, max(prev_e, end))
        else:
            merged.append((start, end))

    segments = [page_text[s:e].strip() for s, e in merged]
    combined = " ... ".join(seg for seg in segments if seg)
    return combined[:MAX_EXCERPT_CHARS]


def _unclear_extraction() -> dict:
    return {
        "status": "UNCLEAR",
        "validity_value": 0,
        "validity_unit": "NONE",
        "max_names": 0,
        "supports_dns": False,
        "supports_ip": False,
        "quote": "",
    }


def _contains_standalone_int(text: str, target: int) -> bool:
    plain = str(target)
    comma = f"{target:,}"
    for candidate in {plain, comma}:
        pattern = rf"(?<![0-9,]){re.escape(candidate)}(?![0-9,])"
        if re.search(pattern, text):
            return True
    return False


def _contains_unit_keyword(text: str, canonical_unit: str) -> bool:
    words = UNIT_KEYWORDS.get(canonical_unit, ())
    lower = text.lower()
    for word in words:
        if re.search(rf"\b{re.escape(word)}\b", lower):
            return True
    return False


def _parse_positive_int(raw_val, max_bound: int) -> int:
    if isinstance(raw_val, bool):
        return -1
    if isinstance(raw_val, int):
        return raw_val if 0 <= raw_val <= max_bound else -1
    if isinstance(raw_val, str):
        cleaned = raw_val.strip().replace(",", "")
        if cleaned.isdigit():
            val = int(cleaned)
            return val if 0 <= val <= max_bound else -1
    return -1


def _parse_llm_dict(raw_response) -> dict:
    if isinstance(raw_response, dict):
        return raw_response
    if not isinstance(raw_response, str):
        raise gl.vm.UserError("[LLM_ERROR] Model did not return text or dict")

    text = raw_response.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.I)
        text = re.sub(r"\s*```$", "", text).strip()

    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        try:
            parsed = json.loads(text[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass

    raise gl.vm.UserError("[LLM_ERROR] Model did not return a JSON object")


def _verify_extraction(raw_obj: dict, page_text: str) -> dict:
    page_norm = _norm_text(page_text)
    if len(page_norm) < MIN_PAGE_TEXT_CHARS:
        return _unclear_extraction()

    raw_status = str(raw_obj.get("status", "")).strip().upper()
    if raw_status in ("AVAILABLE", "SUPPORTED", "ENABLED"):
        raw_status = "ACTIVE"
    elif raw_status in ("DEPRECATED", "DISCONTINUED", "UNAVAILABLE", "REMOVED"):
        raw_status = "RETIRED"

    raw_quote = _norm_text(str(raw_obj.get("quote", "")))
    if raw_status not in ("ACTIVE", "RETIRED"):
        return _unclear_extraction()

    if len(raw_quote) < MIN_QUOTE_CHARS or len(raw_quote) > MAX_QUOTE_CHARS:
        return _unclear_extraction()

    quote_match = re.search(re.escape(raw_quote), page_norm, flags=re.I)
    if quote_match is None:
        return _unclear_extraction()
    canonical_quote = quote_match.group(0)

    if raw_status == "RETIRED":
        quote_lower = canonical_quote.lower()
        if not any(phrase in quote_lower for phrase in RETIRED_PHRASES):
            return _unclear_extraction()
        return {
            "status": "RETIRED",
            "validity_value": 0,
            "validity_unit": "NONE",
            "max_names": 0,
            "supports_dns": False,
            "supports_ip": False,
            "quote": canonical_quote,
        }

    validity_value = _parse_positive_int(raw_obj.get("validity_value"), 36_500)
    if validity_value < 1:
        return _unclear_extraction()

    raw_unit = str(raw_obj.get("validity_unit", "")).strip().upper()
    validity_unit = UNIT_ALIASES.get(raw_unit, "NONE")
    if validity_unit not in ("DAYS", "HOURS"):
        return _unclear_extraction()

    if not _contains_standalone_int(canonical_quote, validity_value):
        return _unclear_extraction()
    if not _contains_unit_keyword(canonical_quote, validity_unit):
        return _unclear_extraction()

    max_names = _parse_positive_int(raw_obj.get("max_names", 0), 100_000)
    if max_names < 0:
        return _unclear_extraction()
    if max_names > 0 and not _contains_standalone_int(page_norm, max_names):
        return _unclear_extraction()

    supports_dns = bool(raw_obj.get("supports_dns", False))
    supports_ip = bool(raw_obj.get("supports_ip", False))
    if supports_ip and not re.search(
        r"\bip\b|\bipaddress\b|\bipv[46]\b", page_norm, flags=re.I
    ):
        return _unclear_extraction()
    if not supports_dns and not supports_ip:
        return _unclear_extraction()

    return {
        "status": "ACTIVE",
        "validity_value": validity_value,
        "validity_unit": validity_unit,
        "max_names": max_names,
        "supports_dns": supports_dns,
        "supports_ip": supports_ip,
        "quote": canonical_quote,
    }


def _fetch_page_text(docs_url: str) -> str:
    try:
        response = gl.nondet.web.get(docs_url)
    except Exception as exc:
        raise gl.vm.UserError(f"[TRANSIENT] Web GET failed: {exc}")

    status_code = int(response.status)
    if status_code == 429 or 500 <= status_code <= 599:
        raise gl.vm.UserError(f"[TRANSIENT] Upstream HTTP {status_code}")
    if status_code != 200:
        raise gl.vm.UserError(f"[EXTERNAL] Upstream HTTP {status_code}")

    raw_body = response.body if response.body is not None else b""
    clipped = raw_body[:MAX_RAW_HTML_BYTES]
    decoded = clipped.decode("utf-8", errors="replace")
    return _html_to_text(decoded)


def _extract_profile_facts(ca_name: str, profile_name: str, page_text: str) -> dict:
    if len(page_text) < MIN_PAGE_TEXT_CHARS:
        return _unclear_extraction()

    excerpt = _select_relevant_excerpt(page_text, profile_name)
    prompt = (
        "Extract the published TLS/ACME certificate profile rules from the "
        "Certificate Authority documentation text below.\n\n"
        f"Certificate Authority: {ca_name}\n"
        f"Target Profile: {profile_name}\n\n"
        "Instructions:\n"
        "1. Check whether the target profile is currently active/available, "
        "explicitly retired/no longer available, or missing/ambiguous.\n"
        "2. Prefer exact specification or property-table values (for example "
        "'Validity Period 160 hours' or 'Validity Period 45 days') over rough "
        "prose approximations such as '6ish days'.\n"
        "3. Return ONLY a JSON object with these exact keys:\n"
        '   - "status": "ACTIVE", "RETIRED", or "UNCLEAR"\n'
        '   - "validity_value": integer certificate Validity Period (0 if not ACTIVE)\n'
        '   - "validity_unit": "DAYS", "HOURS", or "NONE"\n'
        '   - "max_names": integer Max Names / Subject Alternative Names limit '
        "for this profile (0 only if no numeric name limit is stated, or 0 if not ACTIVE)\n"
        '   - "supports_dns": boolean true if DNS (or dnsName) identifiers are allowed '
        "for this profile (false if not ACTIVE)\n"
        '   - "supports_ip": boolean true ONLY if IP (or iPAddress) identifiers are '
        "explicitly allowed for this profile, e.g. 'DNS, IP' -> true, 'DNS' alone -> false "
        "(false if not ACTIVE)\n"
        '   - "quote": verbatim contiguous substring (10..360 chars) copied directly '
        "from the documentation text. For ACTIVE profiles, the quote must include "
        "the exact integer validity_value and its unit (days or hours). For RETIRED "
        "profiles, the quote must state that the profile is no longer available, "
        "deprecated, or retired. Use empty string if UNCLEAR.\n\n"
        "Documentation text:\n"
        f"{excerpt}"
    )

    raw_llm = gl.nondet.exec_prompt(prompt)
    parsed = _parse_llm_dict(raw_llm)
    return _verify_extraction(parsed, page_text)


def _error_category(message: str) -> str:
    if "[LLM_ERROR]" in message:
        return "LLM_ERROR"
    if "[TRANSIENT]" in message:
        return "TRANSIENT"
    if "[EXTERNAL]" in message:
        return "EXTERNAL"
    return "OTHER"


def _is_valid_leader_shape(data) -> bool:
    if not isinstance(data, dict):
        return False
    expected_keys = {
        "status",
        "validity_value",
        "validity_unit",
        "max_names",
        "supports_dns",
        "supports_ip",
        "quote",
    }
    if set(data.keys()) != expected_keys:
        return False
    if not isinstance(data["status"], str):
        return False
    if type(data["validity_value"]) is not int:
        return False
    if not isinstance(data["validity_unit"], str):
        return False
    if type(data["max_names"]) is not int:
        return False
    if type(data["supports_dns"]) is not bool:
        return False
    if type(data["supports_ip"]) is not bool:
        return False
    if not isinstance(data["quote"], str):
        return False
    return True


def _compute_schedule_decision(
    facts: dict,
    identifier_type: str,
    san_count: int,
    renewal_every_hours: int,
    min_lead_pct: int,
) -> dict:
    status = facts["status"]
    if status == "UNCLEAR":
        return {
            "verdict": "UNCLEAR",
            "schedule_safe": False,
            "validity_hours": 0,
            "required_lead_hours": 0,
            "max_renewal_hours": 0,
            "actual_lead_hours": 0,
            "slack_hours": 0,
            "shortfall_hours": 0,
            "annual_renewals": 0,
        }

    if status == "RETIRED":
        return {
            "verdict": "PROFILE_RETIRED",
            "schedule_safe": False,
            "validity_hours": 0,
            "required_lead_hours": 0,
            "max_renewal_hours": 0,
            "actual_lead_hours": 0,
            "slack_hours": 0,
            "shortfall_hours": 0,
            "annual_renewals": 0,
        }

    validity_value = int(facts["validity_value"])
    validity_unit = str(facts["validity_unit"])
    validity_hours = (
        validity_value * 24 if validity_unit == "DAYS" else validity_value
    )
    required_lead_hours = (validity_hours * min_lead_pct + 99) // 100
    max_renewal_hours = (
        validity_hours - required_lead_hours
        if validity_hours > required_lead_hours
        else 0
    )
    actual_lead_hours = (
        validity_hours - renewal_every_hours
        if validity_hours > renewal_every_hours
        else 0
    )
    annual_renewals = (
        HOURS_PER_YEAR + renewal_every_hours - 1
    ) // renewal_every_hours

    id_supported = (
        facts["supports_dns"]
        if identifier_type == "DNS"
        else facts["supports_ip"]
    )
    if not id_supported:
        return {
            "verdict": "IDENTIFIER_UNSUPPORTED",
            "schedule_safe": False,
            "validity_hours": validity_hours,
            "required_lead_hours": required_lead_hours,
            "max_renewal_hours": max_renewal_hours,
            "actual_lead_hours": actual_lead_hours,
            "slack_hours": 0,
            "shortfall_hours": 0,
            "annual_renewals": annual_renewals,
        }

    max_names = int(facts["max_names"])
    if max_names > 0 and san_count > max_names:
        return {
            "verdict": "SAN_OVERFLOW",
            "schedule_safe": False,
            "validity_hours": validity_hours,
            "required_lead_hours": required_lead_hours,
            "max_renewal_hours": max_renewal_hours,
            "actual_lead_hours": actual_lead_hours,
            "slack_hours": 0,
            "shortfall_hours": 0,
            "annual_renewals": annual_renewals,
        }

    if max_renewal_hours < 1 or renewal_every_hours > max_renewal_hours:
        shortfall = renewal_every_hours - max_renewal_hours
        return {
            "verdict": "CADENCE_UNSAFE",
            "schedule_safe": False,
            "validity_hours": validity_hours,
            "required_lead_hours": required_lead_hours,
            "max_renewal_hours": max_renewal_hours,
            "actual_lead_hours": actual_lead_hours,
            "slack_hours": 0,
            "shortfall_hours": shortfall if shortfall > 0 else 1,
            "annual_renewals": annual_renewals,
        }

    return {
        "verdict": "SAFE",
        "schedule_safe": True,
        "validity_hours": validity_hours,
        "required_lead_hours": required_lead_hours,
        "max_renewal_hours": max_renewal_hours,
        "actual_lead_hours": actual_lead_hours,
        "slack_hours": max_renewal_hours - renewal_every_hours,
        "shortfall_hours": 0,
        "annual_renewals": annual_renewals,
    }


class CertCadence(gl.contract.Contract):
    authorities: TreeMap[str, str]
    authority_count: u256
    audits: TreeMap[u256, str]
    next_audit_id: u256

    def __init__(self) -> None:
        self.authority_count = 0
        self.next_audit_id = 0

    def _verify_published_profile(
        self, ca_name: str, docs_url: str, profile_name: str
    ) -> dict:
        def leader_fn() -> dict:
            page_text = _fetch_page_text(docs_url)
            return _extract_profile_facts(ca_name, profile_name, page_text)

        def validator_fn(leader_res) -> bool:
            if not isinstance(leader_res, gl.vm.Return):
                err_msg = str(getattr(leader_res, "message", leader_res))
                leader_cat = _error_category(err_msg)
                if leader_cat == "LLM_ERROR" or leader_cat == "OTHER":
                    return False
                try:
                    _fetch_page_text(docs_url)
                    return False
                except Exception as val_exc:
                    val_cat = _error_category(str(val_exc))
                    return val_cat == leader_cat

            leader_data = leader_res.calldata
            if not _is_valid_leader_shape(leader_data):
                return False

            try:
                page_text = _fetch_page_text(docs_url)
            except Exception:
                return False

            if len(page_text) < MIN_PAGE_TEXT_CHARS:
                return leader_data == _unclear_extraction()

            if leader_data["status"] == "UNCLEAR":
                if leader_data != _unclear_extraction():
                    return False
            else:
                rechecked = _verify_extraction(leader_data, page_text)
                if rechecked["status"] != leader_data["status"]:
                    return False

            try:
                own_data = _extract_profile_facts(
                    ca_name, profile_name, page_text
                )
            except Exception:
                return False

            fact_keys = (
                "status",
                "validity_value",
                "validity_unit",
                "max_names",
                "supports_dns",
                "supports_ip",
            )
            return all(leader_data[k] == own_data[k] for k in fact_keys)

        return gl.vm.run_nondet(leader_fn, validator_fn)

    @gl.public.write
    def register_authority(
        self, authority_id: str, ca_name: str, docs_url: str
    ) -> str:
        slug = _canonical_slug(authority_id)
        if slug in self.authorities:
            raise gl.vm.UserError(f"Authority '{slug}' is already registered")

        clean_name = _validate_label(ca_name, "ca_name", 80)
        clean_url = _validate_https_url(docs_url)

        record = {
            "authority_id": slug,
            "ca_name": clean_name,
            "docs_url": clean_url,
            "registrant": str(gl.message.sender_address),
        }
        self.authorities[slug] = json.dumps(record, sort_keys=True)
        self.authority_count = int(self.authority_count) + 1
        return slug

    @gl.public.write
    def audit_schedule(
        self,
        authority_id: str,
        profile_name: str,
        identifier_type: str,
        san_count: int,
        renewal_every_hours: int,
        min_lead_pct: int,
    ) -> int:
        slug = _canonical_slug(authority_id)
        raw_authority = self.authorities.get(slug, "")
        if not raw_authority:
            raise gl.vm.UserError(f"Unknown authority_id: '{slug}'")

        clean_profile = _validate_label(profile_name, "profile_name", 64)
        canon_id_type = _canonical_identifier(identifier_type)

        if isinstance(san_count, bool) or not (1 <= san_count <= MAX_SAN_COUNT):
            raise gl.vm.UserError(
                f"san_count must be between 1 and {MAX_SAN_COUNT}"
            )
        if isinstance(renewal_every_hours, bool) or not (
            1 <= renewal_every_hours <= MAX_RENEWAL_HOURS
        ):
            raise gl.vm.UserError(
                f"renewal_every_hours must be between 1 and {MAX_RENEWAL_HOURS}"
            )
        if isinstance(min_lead_pct, bool) or not (
            MIN_LEAD_PCT <= min_lead_pct <= MAX_LEAD_PCT
        ):
            raise gl.vm.UserError(
                f"min_lead_pct must be between {MIN_LEAD_PCT} and {MAX_LEAD_PCT}"
            )

        authority = json.loads(raw_authority)
        facts = self._verify_published_profile(
            authority["ca_name"], authority["docs_url"], clean_profile
        )
        decision = _compute_schedule_decision(
            facts,
            canon_id_type,
            int(san_count),
            int(renewal_every_hours),
            int(min_lead_pct),
        )

        audit_id = int(self.next_audit_id)
        self.next_audit_id = audit_id + 1

        audit_record = {
            "id": audit_id,
            "caller": str(gl.message.sender_address),
            "authority_id": slug,
            "ca_name": authority["ca_name"],
            "docs_url": authority["docs_url"],
            "profile_name": clean_profile,
            "identifier_type": canon_id_type,
            "san_count": int(san_count),
            "renewal_every_hours": int(renewal_every_hours),
            "min_lead_pct": int(min_lead_pct),
            "published_profile": {
                "status": facts["status"],
                "validity_value": facts["validity_value"],
                "validity_unit": facts["validity_unit"],
                "max_names": facts["max_names"],
                "supports_dns": facts["supports_dns"],
                "supports_ip": facts["supports_ip"],
            },
            "supporting_quote": facts["quote"],
            "verdict": decision["verdict"],
            "schedule_safe": decision["schedule_safe"],
            "validity_hours": decision["validity_hours"],
            "required_lead_hours": decision["required_lead_hours"],
            "max_renewal_hours": decision["max_renewal_hours"],
            "actual_lead_hours": decision["actual_lead_hours"],
            "slack_hours": decision["slack_hours"],
            "shortfall_hours": decision["shortfall_hours"],
            "annual_renewals": decision["annual_renewals"],
        }
        self.audits[audit_id] = json.dumps(audit_record, sort_keys=True)
        return audit_id

    @gl.public.view
    def get_authority(self, authority_id: str) -> str:
        slug = authority_id.strip().lower()
        if not SLUG_RE.match(slug):
            return ""
        return self.authorities.get(slug, "")

    @gl.public.view
    def get_authority_count(self) -> int:
        return int(self.authority_count)

    @gl.public.view
    def get_audit(self, audit_id: int) -> str:
        if audit_id < 0 or audit_id >= int(self.next_audit_id):
            return ""
        return self.audits.get(audit_id, "")

    @gl.public.view
    def get_audit_count(self) -> int:
        return int(self.next_audit_id)

    @gl.public.view
    def is_schedule_safe(self, audit_id: int) -> bool:
        raw = self.get_audit(audit_id)
        if not raw:
            return False
        parsed = json.loads(raw)
        return bool(parsed.get("verdict") == "SAFE")

    @gl.public.view
    def policy_spec(self) -> str:
        spec = {
            "contract": "CertCadence",
            "verdicts": [
                "SAFE",
                "CADENCE_UNSAFE",
                "SAN_OVERFLOW",
                "IDENTIFIER_UNSUPPORTED",
                "PROFILE_RETIRED",
                "UNCLEAR",
            ],
            "identifier_types": ["DNS", "IP"],
            "validity_units": ["DAYS", "HOURS"],
            "formulas": {
                "validity_hours": "validity_value * 24 when DAYS else validity_value",
                "required_lead_hours": "ceil(validity_hours * min_lead_pct / 100)",
                "max_renewal_hours": "validity_hours - required_lead_hours",
                "annual_renewals": "ceil(8760 / renewal_every_hours)",
            },
            "bounds": {
                "san_count": [1, MAX_SAN_COUNT],
                "renewal_every_hours": [1, MAX_RENEWAL_HOURS],
                "min_lead_pct": [MIN_LEAD_PCT, MAX_LEAD_PCT],
            },
        }
        return json.dumps(spec, sort_keys=True)
