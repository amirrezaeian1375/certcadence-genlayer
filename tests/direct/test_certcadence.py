import json

HTML_LETSENCRYPT_PROFILES = """
<!doctype html>
<html>
<head>
  <title>Profiles - Let's Encrypt</title>
  <script>
    window.__FAKE_PROFILE__ = "Validity Period 999 days Max Names 5000 Identifier Types DNS, IP";
  </script>
  <style>.hidden { display: none; }</style>
</head>
<body>
  <nav>Languages English Türkçe Deutsch</nav>
  <h1>Profiles</h1>
  <h2>classic</h2>
  <p>The classic profile is the default profile selected for all orders which do not request a specific profile.</p>
  <table>
    <tr><td>Validity Period</td><td>90 days</td></tr>
    <tr><td>Revocation Information</td><td>CRL</td></tr>
    <tr><td>Max Names</td><td>100</td></tr>
    <tr><td>Identifier Types</td><td>DNS</td></tr>
  </table>
  <h2>tlsserver</h2>
  <p>And finally the resulting certificate is valid for only 45 days, in preparation for upcoming restrictions.</p>
  <table>
    <tr><td>Validity Period</td><td>45 days</td></tr>
    <tr><td>Revocation Information</td><td>CRL</td></tr>
    <tr><td>Max Names</td><td>25</td></tr>
    <tr><td>Identifier Types</td><td>DNS</td></tr>
  </table>
  <h2>shortlived</h2>
  <p>The shortlived profile is identical to the tlsserver profile, with one key distinction: the resulting certificate is only valid for 6ish days.</p>
  <table>
    <tr><td>Validity Period</td><td>160 hours</td></tr>
    <tr><td>Revocation Information</td><td>CRL</td></tr>
    <tr><td>Max Names</td><td>25</td></tr>
    <tr><td>Identifier Types</td><td>DNS, IP</td></tr>
  </table>
  <h2>tlsclient</h2>
  <p>As of July 8, 2026, this profile is no longer available.</p>
</body>
</html>
"""


def llm_json(payload: dict) -> str:
    """genlayer-test 0.30.x parses string mocks once via json.loads; double-encode
    so GenVM v0.4 receives the JSON string just as the live host returns it."""
    return json.dumps(json.dumps(payload))


def deploy_and_register(direct_vm, direct_deploy, direct_alice):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/certcadence.py")
    slug = contract.register_authority(
        "LetsEncrypt",
        "Let's Encrypt",
        "https://letsencrypt.org/docs/profiles/",
    )
    assert slug == "letsencrypt"
    return contract


def mock_ca_docs_and_llm(
    direct_vm, llm_payload: dict, html_body: str = HTML_LETSENCRYPT_PROFILES
):
    direct_vm.mock_web(
        r".*letsencrypt\.org/docs/profiles/.*",
        {"status": 200, "body": html_body},
    )
    direct_vm.mock_llm(
        r".*Extract the published TLS/ACME certificate profile rules.*",
        llm_json(llm_payload),
    )


def test_safe_days_profile_with_lead_buffer_and_validator_agreement(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 45,
            "validity_unit": "DAYS",
            "max_names": 25,
            "supports_dns": True,
            "supports_ip": False,
            "quote": "Validity Period 45 days Revocation Information CRL Max Names 25 Identifier Types DNS",
        },
    )

    audit_id = contract.audit_schedule(
        "letsencrypt", "tlsserver", "DNS", 10, 480, 34
    )
    assert audit_id == 0
    assert contract.get_audit_count() == 1
    assert contract.is_schedule_safe(audit_id) is True

    audit = json.loads(contract.get_audit(audit_id))
    assert audit["verdict"] == "SAFE"
    assert audit["schedule_safe"] is True
    assert audit["validity_hours"] == 1080
    assert audit["required_lead_hours"] == 368
    assert audit["max_renewal_hours"] == 712
    assert audit["actual_lead_hours"] == 600
    assert audit["slack_hours"] == 232
    assert audit["shortfall_hours"] == 0
    assert audit["annual_renewals"] == 19
    assert direct_vm.run_validator() is True


def test_safe_hours_shortlived_ip_certificate(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 160,
            "validity_unit": "HOURS",
            "max_names": 25,
            "supports_dns": True,
            "supports_ip": True,
            "quote": "Validity Period 160 hours Revocation Information CRL Max Names 25 Identifier Types DNS, IP",
        },
    )

    audit_id = contract.audit_schedule(
        "letsencrypt", "shortlived", "IP", 2, 96, 35
    )
    assert contract.is_schedule_safe(audit_id) is True

    audit = json.loads(contract.get_audit(audit_id))
    assert audit["verdict"] == "SAFE"
    assert audit["validity_hours"] == 160
    assert audit["required_lead_hours"] == 56
    assert audit["max_renewal_hours"] == 104
    assert audit["actual_lead_hours"] == 64
    assert audit["slack_hours"] == 8
    assert audit["annual_renewals"] == 92
    assert direct_vm.run_validator() is True


def test_cadence_unsafe_when_renewal_interval_exceeds_lead_margin(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 160,
            "validity_unit": "HOURS",
            "max_names": 25,
            "supports_dns": True,
            "supports_ip": True,
            "quote": "Validity Period 160 hours Revocation Information CRL Max Names 25 Identifier Types DNS, IP",
        },
    )

    audit_id = contract.audit_schedule(
        "letsencrypt", "shortlived", "IP", 2, 120, 35
    )
    assert contract.is_schedule_safe(audit_id) is False

    audit = json.loads(contract.get_audit(audit_id))
    assert audit["verdict"] == "CADENCE_UNSAFE"
    assert audit["max_renewal_hours"] == 104
    assert audit["shortfall_hours"] == 16
    assert audit["slack_hours"] == 0
    assert direct_vm.run_validator() is True


def test_identifier_unsupported_when_requesting_ip_on_dns_only_profile(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 45,
            "validity_unit": "DAYS",
            "max_names": 25,
            "supports_dns": True,
            "supports_ip": False,
            "quote": "Validity Period 45 days Revocation Information CRL Max Names 25 Identifier Types DNS",
        },
    )

    audit_id = contract.audit_schedule(
        "letsencrypt", "tlsserver", "IPV4", 1, 240, 34
    )
    assert contract.is_schedule_safe(audit_id) is False
    audit = json.loads(contract.get_audit(audit_id))
    assert audit["identifier_type"] == "IP"
    assert audit["verdict"] == "IDENTIFIER_UNSUPPORTED"


def test_san_overflow_when_san_count_exceeds_max_names(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 45,
            "validity_unit": "DAYS",
            "max_names": 25,
            "supports_dns": True,
            "supports_ip": False,
            "quote": "Validity Period 45 days Revocation Information CRL Max Names 25 Identifier Types DNS",
        },
    )

    audit_id = contract.audit_schedule(
        "letsencrypt", "tlsserver", "DNS", 40, 240, 34
    )
    assert contract.is_schedule_safe(audit_id) is False
    assert json.loads(contract.get_audit(audit_id))["verdict"] == "SAN_OVERFLOW"


def test_retired_profile_returns_profile_retired(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "RETIRED",
            "validity_value": 0,
            "validity_unit": "NONE",
            "max_names": 0,
            "supports_dns": False,
            "supports_ip": False,
            "quote": "As of July 8, 2026, this profile is no longer available.",
        },
    )

    audit_id = contract.audit_schedule(
        "letsencrypt", "tlsclient", "DNS", 1, 720, 34
    )
    assert contract.is_schedule_safe(audit_id) is False
    audit = json.loads(contract.get_audit(audit_id))
    assert audit["verdict"] == "PROFILE_RETIRED"
    assert audit["published_profile"]["status"] == "RETIRED"
    assert direct_vm.run_validator() is True


def test_retired_claim_without_retirement_phrase_fails_closed_to_unclear(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "RETIRED",
            "validity_value": 0,
            "validity_unit": "NONE",
            "max_names": 0,
            "supports_dns": False,
            "supports_ip": False,
            "quote": "The classic profile is the default profile selected for all orders",
        },
    )

    audit_id = contract.audit_schedule(
        "letsencrypt", "classic", "DNS", 1, 720, 34
    )
    audit = json.loads(contract.get_audit(audit_id))
    assert audit["verdict"] == "UNCLEAR"
    assert audit["supporting_quote"] == ""


def test_validator_accepts_different_valid_quote_span_for_same_facts(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 45,
            "validity_unit": "DAYS",
            "max_names": 25,
            "supports_dns": True,
            "supports_ip": False,
            "quote": "And finally the resulting certificate is valid for only 45 days",
        },
    )
    contract.audit_schedule("letsencrypt", "tlsserver", "DNS", 5, 480, 34)

    direct_vm.clear_mocks()
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 45,
            "validity_unit": "DAYS",
            "max_names": 25,
            "supports_dns": True,
            "supports_ip": False,
            "quote": "Validity Period 45 days Revocation Information CRL Max Names 25 Identifier Types DNS",
        },
    )
    assert direct_vm.run_validator() is True


def test_validator_rejects_divergent_identifier_or_validity_facts(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 45,
            "validity_unit": "DAYS",
            "max_names": 25,
            "supports_dns": True,
            "supports_ip": False,
            "quote": "Validity Period 45 days Revocation Information CRL Max Names 25 Identifier Types DNS",
        },
    )
    contract.audit_schedule("letsencrypt", "tlsserver", "DNS", 5, 480, 34)

    direct_vm.clear_mocks()
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 90,
            "validity_unit": "DAYS",
            "max_names": 100,
            "supports_dns": True,
            "supports_ip": False,
            "quote": "Validity Period 90 days Revocation Information CRL Max Names 100 Identifier Types DNS",
        },
    )
    assert direct_vm.run_validator() is False


def test_validator_rejects_forged_leader_quote(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 45,
            "validity_unit": "DAYS",
            "max_names": 25,
            "supports_dns": True,
            "supports_ip": False,
            "quote": "Validity Period 45 days Revocation Information CRL Max Names 25 Identifier Types DNS",
        },
    )
    contract.audit_schedule("letsencrypt", "tlsserver", "DNS", 5, 480, 34)

    forged_leader = {
        "status": "ACTIVE",
        "validity_value": 45,
        "validity_unit": "DAYS",
        "max_names": 25,
        "supports_dns": True,
        "supports_ip": False,
        "quote": "Invented sentence claiming 45 days that does not exist on the page.",
    }
    assert direct_vm.run_validator(leader_result=forged_leader) is False


def test_fabricated_quote_or_ungrounded_max_names_fails_closed(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 90,
            "validity_unit": "DAYS",
            "max_names": 777,
            "supports_dns": True,
            "supports_ip": False,
            "quote": "Validity Period 90 days Revocation Information CRL Max Names 100 Identifier Types DNS",
        },
    )

    audit_id = contract.audit_schedule(
        "letsencrypt", "classic", "DNS", 10, 720, 34
    )
    assert json.loads(contract.get_audit(audit_id))["verdict"] == "UNCLEAR"


def test_substring_number_mismatch_and_unit_mismatch_fail_closed(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 16,
            "validity_unit": "HOURS",
            "max_names": 25,
            "supports_dns": True,
            "supports_ip": True,
            "quote": "Validity Period 160 hours Revocation Information CRL Max Names 25 Identifier Types DNS, IP",
        },
    )
    audit_0 = contract.audit_schedule(
        "letsencrypt", "shortlived", "DNS", 1, 8, 34
    )
    assert json.loads(contract.get_audit(audit_0))["verdict"] == "UNCLEAR"

    direct_vm.clear_mocks()
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 160,
            "validity_unit": "DAYS",
            "max_names": 25,
            "supports_dns": True,
            "supports_ip": True,
            "quote": "Validity Period 160 hours Revocation Information CRL Max Names 25 Identifier Types DNS, IP",
        },
    )
    audit_1 = contract.audit_schedule(
        "letsencrypt", "shortlived", "DNS", 1, 8, 34
    )
    assert json.loads(contract.get_audit(audit_1))["verdict"] == "UNCLEAR"


def test_script_content_is_stripped_and_cannot_ground_quote(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 999,
            "validity_unit": "DAYS",
            "max_names": 5000,
            "supports_dns": True,
            "supports_ip": True,
            "quote": "Validity Period 999 days Max Names 5000 Identifier Types DNS, IP",
        },
    )
    audit_id = contract.audit_schedule(
        "letsencrypt", "classic", "DNS", 1, 720, 34
    )
    assert json.loads(contract.get_audit(audit_id))["verdict"] == "UNCLEAR"


def test_empty_html_shell_returns_unclear_without_llm(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    direct_vm.mock_web(
        r".*letsencrypt\.org.*",
        {"status": 200, "body": "<html><body><div id='app'></div></body></html>"},
    )
    direct_vm._strict_mock_mode = True

    audit_id = contract.audit_schedule(
        "letsencrypt", "classic", "DNS", 1, 720, 34
    )
    assert json.loads(contract.get_audit(audit_id))["verdict"] == "UNCLEAR"
    assert direct_vm.run_validator() is True


def test_long_page_excerpt_selector_surfaces_deep_profile(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    filler = "General WebPKI background prose without numbers. " * 450
    deep_section = (
        "<h2>iotmesh</h2><p>The iotmesh profile issues certificates with "
        "Validity Period 30 days and Max Names 10 for Identifier Types DNS.</p>"
    )
    long_html = f"<html><body><p>{filler}</p>{deep_section}</body></html>"

    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 30,
            "validity_unit": "DAYS",
            "max_names": 10,
            "supports_dns": True,
            "supports_ip": False,
            "quote": "Validity Period 30 days and Max Names 10 for Identifier Types DNS.",
        },
        html_body=long_html,
    )

    audit_id = contract.audit_schedule(
        "letsencrypt", "iotmesh", "DNS", 5, 360, 30
    )
    audit = json.loads(contract.get_audit(audit_id))
    assert audit["verdict"] == "SAFE"
    assert audit["validity_hours"] == 720
    assert audit["max_renewal_hours"] == 504
    assert audit["slack_hours"] == 144


def test_http_503_and_404_revert_without_writing_state(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    direct_vm.mock_web(
        r".*letsencrypt\.org.*",
        {"status": 503, "body": "Service Unavailable"},
    )
    with direct_vm.expect_revert("[TRANSIENT] Upstream HTTP 503"):
        contract.audit_schedule("letsencrypt", "classic", "DNS", 1, 720, 34)
    assert contract.get_audit_count() == 0

    direct_vm.clear_mocks()
    direct_vm.mock_web(
        r".*letsencrypt\.org.*",
        {"status": 404, "body": "Not Found"},
    )
    with direct_vm.expect_revert("[EXTERNAL] Upstream HTTP 404"):
        contract.audit_schedule("letsencrypt", "classic", "DNS", 1, 720, 34)
    assert contract.get_audit_count() == 0


def test_llm_error_forces_validator_disagreement_for_leader_rotation(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    mock_ca_docs_and_llm(
        direct_vm,
        {
            "status": "ACTIVE",
            "validity_value": 90,
            "validity_unit": "DAYS",
            "max_names": 100,
            "supports_dns": True,
            "supports_ip": False,
            "quote": "Validity Period 90 days Revocation Information CRL Max Names 100 Identifier Types DNS",
        },
    )
    contract.audit_schedule("letsencrypt", "classic", "DNS", 1, 720, 34)

    from genlayer import vm as gl_vm

    assert (
        direct_vm.run_validator(
            leader_error=gl_vm.UserError(
                "[LLM_ERROR] Model did not return a JSON object"
            )
        )
        is False
    )


def test_authority_registry_is_immutable_and_multi_tenant(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    assert contract.get_authority_count() == 1
    info = json.loads(contract.get_authority("LETSENCRYPT"))
    assert info["ca_name"] == "Let's Encrypt"

    direct_vm.sender = direct_bob
    with direct_vm.expect_revert("already registered"):
        contract.register_authority(
            "letsencrypt", "Spoof CA", "https://spoof.example.com/profiles"
        )

    slug2 = contract.register_authority(
        "apple-root", "Apple Root Program", "https://support.apple.com/en-us/102028"
    )
    assert slug2 == "apple-root"
    assert contract.get_authority_count() == 2


def test_url_hygiene_rejects_unsafe_urls(direct_vm, direct_deploy, direct_alice):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/certcadence.py")

    bad_urls = [
        "http://letsencrypt.org/docs/profiles/",
        "https://localhost/profiles",
        "https://127.0.0.1/profiles",
        "https://letsencrypt.org:8443/docs/profiles/",
        "https://user@letsencrypt.org/docs/profiles/",
        "https://letsencrypt.org/docs/profiles/#shortlived",
        "https://ca.internal.local/profiles",
    ]
    for idx, url in enumerate(bad_urls):
        with direct_vm.expect_revert("valid public HTTPS URL"):
            contract.register_authority(f"ca-{idx}", "Test CA", url)


def test_input_validation_reverts_before_nondet_calls(
    direct_vm, direct_deploy, direct_alice
):
    contract = deploy_and_register(direct_vm, direct_deploy, direct_alice)
    direct_vm._strict_mock_mode = True

    with direct_vm.expect_revert("Unknown authority_id"):
        contract.audit_schedule("unknown-ca", "classic", "DNS", 1, 720, 34)

    with direct_vm.expect_revert("Unsupported identifier_type"):
        contract.audit_schedule("letsencrypt", "classic", "EMAIL", 1, 720, 34)

    with direct_vm.expect_revert("san_count"):
        contract.audit_schedule("letsencrypt", "classic", "DNS", 0, 720, 34)

    with direct_vm.expect_revert("renewal_every_hours"):
        contract.audit_schedule("letsencrypt", "classic", "DNS", 1, 9000, 34)

    with direct_vm.expect_revert("min_lead_pct"):
        contract.audit_schedule("letsencrypt", "classic", "DNS", 1, 720, 95)


def test_policy_spec_and_missing_audit_views(
    direct_vm, direct_deploy, direct_alice
):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/certcadence.py")

    spec = json.loads(contract.policy_spec())
    assert spec["verdicts"] == [
        "SAFE",
        "CADENCE_UNSAFE",
        "SAN_OVERFLOW",
        "IDENTIFIER_UNSUPPORTED",
        "PROFILE_RETIRED",
        "UNCLEAR",
    ]
    assert contract.get_audit(42) == ""
    assert contract.is_schedule_safe(42) is False
