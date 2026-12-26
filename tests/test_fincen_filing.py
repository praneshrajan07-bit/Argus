"""The SAR filing ARGUS writes: accepted by FinCEN's own schema, and called ready only when nothing is missing.

FinCEN's documents used here: the schema files in `tests/fixtures/fincen_schema`, and the FinCEN SAR XML Schema User Guide,
version 1.6 (August 2021), quoted by section.
"""
from __future__ import annotations

import copy
import datetime as dt
import json
import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any

import pytest

from argus_verify.fincen_rules import activity_type_of, broken_rules, is_made_up_number, legal_name, still_missing
from argus_verify.fincen_schema import FINCEN_NS, schema_errors
from argus_verify.fincen_tables import ACTIVITY_SUBTYPES, ACTIVITY_TYPES
from argus_verify.fincen_xml import (
    TYPOLOGY_TO_FINCEN_CLASSIFICATION,
    FilingInstitutionConfig,
    FinCENCompilationResult,
    chunk_narrative_for_fincen,
    compile_fincen_sar_xml,
    fincen_today,
    sample_filing_details,
    validate_fincen_sar_xml,
)
from argus_verify.ledger import CanonicalLedger
from argus_verify.proposer import NarrativeSections, ProposedInvestigation

from .fincen_validator import official_errors

WALLET = "0x111122223333444455556666777788889999abcd"
ADDRESS = {"street": "200 Example Street", "city": "Anytown", "state": "CA", "postal_code": "90001", "country": "US"}


def _q(name: str) -> str:
    return f"{{{FINCEN_NS}}}{name}"


def _case(
    subject: str = "E-ORG", typologies: tuple[str, ...] = ("STRUCTURING",)
) -> tuple[CanonicalLedger, ProposedInvestigation]:
    """An invented bank with an organization, a person, someone of unknown kind and an account nobody is known to own."""
    entities = [("E-ORG", "BUSINESS", "Harbor Lane Imports LLC"), ("E-PERSON", "PERSON", "Janice Mann"), ("E-WHO", "UNKNOWN", "J. Doe")]
    accounts = [("A-ORG", None), ("A-PERSON", None), (WALLET, None), ("A-WHO", "BANK-9"), ("A-LOST", None)]
    owners = [("E-ORG", "A-ORG"), ("E-PERSON", "A-PERSON"), ("E-PERSON", WALLET), ("E-WHO", "A-WHO")]
    ledger = CanonicalLedger.build(
        namespace="filing",
        entities=[{"id": i, "entity_type": kind, "name": name} for i, kind, name in entities],
        accounts=[{"id": i, "account_type": "CHECKING", "currency": "USD", "bank_id": bank} for i, bank in accounts],
        relationships=[
            {"id": f"R{n}", "entity_id": e, "account_id": a, "role": "OWNER", "valid_from": "2020-01-01T00:00:00Z", "valid_to": None}
            for n, (e, a) in enumerate(owners)
        ],
        transactions=[
            {
                "id": f"T{n}", "event_type": "CASH_DEPOSIT", "source_account_id": None, "target_account_id": "A-ORG", "amount": "9500.00",
                "currency": "USD", "event_at": f"2026-08-{10 + n}T15:00:00Z", "posted_at": f"2026-08-{10 + n}T15:00:00Z",
            }
            for n in range(3)
        ],
    )
    proposal = ProposedInvestigation(
        case_id="CASE-FILING", subject_id=subject, typologies=list(typologies), cited_event_ids=["T0", "T1", "T2"],
        cited_entity_ids=[subject] if subject in ledger.entities else [], cited_account_ids=[], factual_claims=[],
        sections=NarrativeSections(who="x", what="x", where="x", when="x", why="x", how="x"),
    )
    return ledger, proposal


def _file(
    details: dict[str, Any] | None,
    subject: str = "E-ORG",
    narrative: str = "Three cash deposits of $9,500 were made on three days in a row.",
    typologies: tuple[str, ...] = ("STRUCTURING",),
) -> FinCENCompilationResult:
    ledger, proposal = _case(subject, typologies)
    config = FilingInstitutionConfig.from_dict(json.loads(json.dumps(details))) if details is not None else None
    return compile_fincen_sar_xml(proposal, ledger, narrative, {"USD": "28500.00"}, institution=config)


def _details(**changes: Any) -> dict[str, Any]:
    """A complete set of details. A change of None takes a field away."""
    details = sample_filing_details("Pacific Meridian Bank N.A.", "E-ORG")
    details.update(changes)
    return {key: value for key, value in details.items() if value is not None}


PERSON = {
    "last_name": "Mann", "first_name": "Janice", "middle_name": "Q", "suffix": "Jr", "address": ADDRESS, "taxpayer_number": "660-62-3560",
    "document_type": "DRIVERS_LICENSE", "document_number": "D 123-4567", "document_country": "US", "document_state": "CA",
    "birth_date": "1980-10-25", "sex": "FEMALE",
}
ALL_UNKNOWN = ["address", "taxpayer_number", "document", "birth_date", "sex", "first_name"]


# Every kind of filing passes FinCEN's schema

KINDS: dict[str, tuple[dict[str, Any] | None, dict[str, Any]]] = {
    "a draft without any details": (None, {}),
    "a complete filing": (_details(), {}),
    "a person": (_details(subjects={"E-PERSON": PERSON}), {"subject": "E-PERSON"}),
    "a person about whom the bank knows only the name": (
        _details(subjects={"E-PERSON": {"last_name": "Mann", "unknown": ALL_UNKNOWN}}), {"subject": "E-PERSON"}),
    "nobody knows the subject": (
        _details(subjects={"A-LOST": {"unknown": ["everything"]}}), {"subject": "A-LOST"}),
    "an address abroad": (
        _details(subjects={"E-ORG": {"address": {"street": "1 Rue Exemple", "city": "Lyon", "postal_code": "69001", "country": "FR"},
                                     "unknown": ["taxpayer_number", "document"]}}), {}),
    "a passport": (
        _details(subjects={"E-PERSON": {**PERSON, "document_type": "PASSPORT", "document_state": None, "document_country": "FR"}}),
        {"subject": "E-PERSON"}),
    "another document": (
        _details(subjects={"E-PERSON": {**PERSON, "document_type": "OTHER", "document_state": None, "document_description": "Student ID"}}),
        {"subject": "E-PERSON"}),
    "a branch": (_details(no_branch_involved=False, branch_address=ADDRESS, branch_rssd="445564615"), {}),
    "a casino": (
        _details(filing_institution_type="CASINO", activity_at_filing_institution=False, activity_institution_tin="660623559",
                 activity_institution_address=ADDRESS, activity_institution_regulator="NOT_APPLICABLE",
                 activity_institution_type="CASINO", activity_institution_subtype="101"), {}),
    "a broker": (_details(filing_institution_type="SECURITIES_FUTURES", filing_institution_subtype="535"), {}),
    "another kind of institution": (
        _details(filing_institution_type="OTHER", filing_institution_type_description="Prepaid card program manager"), {}),
    "a continuing report": (
        _details(is_continuing_activity=True, prior_document_number="31000012345678", prior_cumulative_usd="28500.00"), {}),
    "a corrected joint report": (_details(is_corrects_amends=True, is_joint_report=True), {}),
    "IP addresses and cyber indicators": (
        _details(activity_ip_addresses=["203.0.113.42", {"ip_address": "2001:db8::1", "timestamp_utc": "2026-06-15T11:00:00Z"}],
                 cyber_event_indicators=[
                     {"event_type_code": "8", "event_value_text": "203.0.113.42", "event_timestamp_utc": "2026-06-15T10:00:00Z"},
                     {"event_type_code": "999", "event_value_text": "session 9", "other_type_text": "Session id"}]), {}),
    "several kinds of activity, one of them unknown to FinCEN": (
        _details(), {"typologies": ("STRUCTURING", "LAYERING", "WIRE_FRAUD", "TERRORIST_FINANCING", "ROUND_TRIPPING")}),
    "a long narrative with line breaks and symbols": (
        _details(), {"narrative": "First paragraph, 5 < 6 & \"quoted\".\r\n\r\n\tSecond \u2013 é \U0001f600.\n" + "Words to fill the page. " * 500}),
}


@pytest.mark.parametrize("name", KINDS)
def test_every_kind_of_filing_passes_fincens_schema(name: str) -> None:
    details, how = KINDS[name]
    result = _file(details, **how)
    assert official_errors(result.xml_bytes) == []
    check = validate_fincen_sar_xml(result.xml_bytes)
    assert check.errors == []
    assert check.filing_readiness == result.filing_readiness
    if details is not None:
        assert result.placeholder_warnings == () and result.filing_readiness == "EFILING_SUBMISSION_READY"


def test_a_draft_says_what_is_missing_and_never_that_it_is_ready() -> None:
    result = _file(None)
    assert result.filing_readiness == "DRAFT_PLACEHOLDER_TIN"
    text = "\n".join(result.placeholder_warnings)
    for words in ("000000000", "primary federal regulator", "type of institution", "telephone", "item 59", "item 16", "item 18", "address"):
        assert words in text, words


# "Ready" goes away when anything is missing

_REQUIRED = (
    "transmitter_name", "transmitter_tin", "transmitter_address", "transmitter_phone", "filing_institution_name", "filing_institution_tin",
    "filing_institution_address", "filing_institution_regulator", "filing_institution_type", "contact_office_name", "contact_office_phone",
    "activity_institution_name", "activity_at_filing_institution", "no_branch_involved", "subjects",
)


@pytest.mark.parametrize("name", _REQUIRED)
def test_without_one_of_the_banks_details_a_filing_is_not_ready(name: str) -> None:
    result = _file(_details(**{name: None}))
    assert result.filing_readiness != "EFILING_SUBMISSION_READY" and result.placeholder_warnings
    assert validate_fincen_sar_xml(result.xml_bytes).valid, "a draft still has the shape FinCEN wants"


@pytest.mark.parametrize("part", ADDRESS)
@pytest.mark.parametrize("whose", ["transmitter_address", "filing_institution_address"])
def test_without_one_part_of_an_address_a_filing_is_not_ready(whose: str, part: str) -> None:
    address = {key: value for key, value in ADDRESS.items() if key != part}
    assert _file(_details(**{whose: address})).filing_readiness == "DRAFT_INCOMPLETE"


@pytest.mark.parametrize("name", ["last_name", "first_name", "address", "taxpayer_number", "document_number", "birth_date", "sex"])
def test_what_is_neither_given_nor_called_unknown_keeps_a_person_a_draft(name: str) -> None:
    """ARGUS never says "unknown" on its own: that is a statement to FinCEN, and only the bank can make it."""
    person = {key: value for key, value in PERSON.items() if key != name and not (name == "document_number" and key.startswith("document"))}
    if name == "last_name":  # the records know the whole name, but not which part of it is the last name
        person = {key: value for key, value in person.items() if key != "first_name"}
    result = _file(_details(subjects={"E-PERSON": person}), subject="E-PERSON")
    assert result.filing_readiness == "DRAFT_INCOMPLETE"
    assert b"UnknownIndicator" not in result.xml_bytes and b"UnknownGenderIndicator" not in result.xml_bytes
    if name not in ("last_name", "first_name"):
        said = {"document_number": "document"}.get(name, name)
        ready = _file(_details(subjects={"E-PERSON": {**person, "unknown": [said]}}), subject="E-PERSON")
        assert ready.filing_readiness == "EFILING_SUBMISSION_READY"


@pytest.mark.parametrize(
    ("changes", "words"),
    [
        ({"transmitter_tin": "123456789", "filing_institution_tin": "123456789"}, "placeholder"),
        ({"filing_institution_tin": "111111111"}, "placeholder"),
        ({"filing_institution_tin": "66062355"}, "9 digits"),
        ({"filing_institution_name": "ARGUS DRAFT INSTITUTION (UNFILED)"}, "placeholder"),
        ({"transmitter_phone": "555-0100"}, "10 digits"),
        ({"transmitter_phone": "5555555555"}, "10 digits"),
        ({"contact_office_phone": "call me"}, "16 digits"),
        ({"transmitter_control_code": "TBSATEST"}, "test system"),
        ({"transmitter_control_code": "X1234567"}, "start with P"),
        ({"filing_institution_address": {**ADDRESS, "state": "ON"}}, "ON is not a state"),
        ({"filing_institution_address": {**ADDRESS, "postal_code": "9000"}}, "ZIP"),
        ({"filing_institution_address": {**ADDRESS, "postal_code": "900010000"}}, "ZIP"),
        ({"filing_institution_address": {**ADDRESS, "country": "FR"}}, "no states"),
        ({"filing_institution_type": "SECURITIES_FUTURES"}, "subtype"),
        ({"filing_institution_type": "OTHER"}, "description"),
        ({"no_branch_involved": True, "branch_address": ADDRESS}, "not both"),
        ({"filing_date_yyyymmdd": "20990101"}, "future"),
        ({"cyber_event_indicators": [{"event_type_code": "999", "event_value_text": "x"}]}, "description"),
        ({"subjects": {"E-ORG": {"address": ADDRESS, "sex": "MALE", "unknown": ["taxpayer_number", "document"]}}}, "no date of birth and no sex"),
        ({"subjects": {"E-ORG": {"address": ADDRESS, "no_account_involved": True, "unknown": ["taxpayer_number", "document"]}}}, "item 27"),
        ({"subjects": {"E-ORG": {"address": ADDRESS, "taxpayer_number": "999999999", "unknown": ["document"]}}}, "placeholder"),
        ({"subjects": {"E-ORG": {"address": ADDRESS, "document_type": "PASSPORT", "document_number": "1", "unknown": ["taxpayer_number"]}}}, "country"),
    ],
)
def test_a_wrong_detail_keeps_a_filing_a_draft(changes: dict[str, Any], words: str) -> None:
    result = _file(_details(**changes))
    assert result.filing_readiness != "EFILING_SUBMISSION_READY"
    assert any(words in line for line in result.placeholder_warnings), result.placeholder_warnings
    assert official_errors(result.xml_bytes) == []


def test_a_customers_number_is_never_repeated_in_a_message() -> None:
    result = _file(_details(subjects={"E-ORG": {"address": ADDRESS, "taxpayer_number": "777777777", "unknown": ["document"]}}))
    assert result.placeholder_warnings and not any("777777777" in line for line in result.placeholder_warnings)


# What the bank states is checked before it is written

@pytest.mark.parametrize(
    ("changes", "words"),
    [
        ({"favourite_colour": "blue"}, "Unknown FilingInstitutionConfig field"),
        ({"transmitter_address": {**ADDRESS, "planet": "Earth"}}, "Unknown FilingInstitutionConfig.transmitter_address field"),
        ({"transmitter_address": "100 Example Street"}, "must be a JSON object"),
        ({"no_branch_involved": "false"}, "true or false"),
        ({"prior_cumulative_usd": 1.5}, "float"),
        ({"filing_institution_regulator": "THE_FED"}, "not known"),
        ({"activity_institution_tin": "660623559"}, "count for both"),
        ({"subjects": {"E-ORG": {"unknown": ["shoe_size"]}}}, "cannot name"),
        ({"subjects": {"E-ORG": {"address": ADDRESS, "unknown": ["city"]}}}, "also marked as unknown"),
        ({"subjects": {"E-ORG": {"taxpayer_number": "1", "unknown": ["everything"]}}}, "also marked as unknown"),
        ({"subjects": {"E-ORG": {"sex": "F"}}}, "FEMALE or MALE"),
        ({"subjects": {"E-ORG": {"last_name": "Someone Else"}}}, "somebody else"),
        ({"filing_institution_name": "Bank " * 40}, "at most 150"),
    ],
)
def test_details_that_make_no_sense_are_refused(changes: dict[str, Any], words: str) -> None:
    with pytest.raises(ValueError, match=words):
        _file(_details(**changes))


def test_accounts_stand_under_the_bank_that_holds_them() -> None:
    known = _file(_details(subjects={"E-WHO": {"last_name": "Doe", "unknown": ALL_UNKNOWN}}, account_bank_tins={"BANK-9": "66-0623561"}), subject="E-WHO")
    assert b"660623561" in known.xml_bytes and known.notes == ()
    guess = _file(_details(subjects={"E-WHO": {"last_name": "Doe", "unknown": ALL_UNKNOWN}}), subject="E-WHO")
    banks = ET.fromstring(guess.xml_bytes).findall(f".//{_q('PartyAccountAssociation')}/{_q('Party')}")
    assert len(banks) == 1 and banks[0].find(_q("PartyIdentification")) is None, "ARGUS must not guess another bank's number"
    assert any("item 27" in note for note in guess.notes)


def test_a_wallet_address_stays_whole_and_the_reader_is_told_where_it_went() -> None:
    result = _file(_details(subjects={"E-PERSON": PERSON}), subject="E-PERSON")
    assert result.digital_wallet_addresses == [WALLET] and WALLET.encode() in result.xml_bytes
    assert any("no field for a wallet" in note for note in result.notes)


def test_the_time_of_an_indicator_that_is_no_ip_address_is_left_out_and_said() -> None:
    """Guide, section 4.9: a date or time with any other type is "Fatal"."""
    clue = {"event_type_code": "5", "event_value_text": "8080", "event_timestamp_utc": "2026-06-15T10:00:00Z"}
    result = _file(_details(cyber_event_indicators=[clue]))
    assert b"CyberEventTimeStampText" not in result.xml_bytes and any("time is left out" in note for note in result.notes)


# The codes under items 32 to 42

def test_every_typology_goes_into_a_box_that_exists_and_fits() -> None:
    for typology, (kind, subtype) in TYPOLOGY_TO_FINCEN_CLASSIFICATION.items():
        assert subtype in ACTIVITY_SUBTYPES and activity_type_of(subtype) == kind, typology
    assert ACTIVITY_SUBTYPES[TYPOLOGY_TO_FINCEN_CLASSIFICATION["STRUCTURING"][1]] == "Transaction(s) below CTR threshold"
    assert ACTIVITY_SUBTYPES[TYPOLOGY_TO_FINCEN_CLASSIFICATION["LAYERING"][1]] == "Suspicious use of multiple accounts"
    assert ACTIVITY_SUBTYPES[TYPOLOGY_TO_FINCEN_CLASSIFICATION["WIRE_FRAUD"][1]] == "Wire transfer"
    assert "terrorist" in ACTIVITY_SUBTYPES[TYPOLOGY_TO_FINCEN_CLASSIFICATION["TERRORIST_FINANCING"][1]]
    assert all(activity_type_of(subtype) in ACTIVITY_TYPES for subtype in ACTIVITY_SUBTYPES)


@pytest.mark.parametrize(
    ("typologies", "description"),
    [
        (("OTHER_SUSPICIOUS",), "Described in the narrative"),
        (("ROUND_TRIPPING",), "round tripping"),
        (("ROUND_TRIPPING", "MULE_ACCOUNT"), "round tripping; mule account"),
        (("A_VERY_LONG_NAME_THAT_NOBODY_COULD_EVER_FIT_INTO_FIFTY_CHARACTERS",), "Described in the narrative"),
    ],
)
def test_an_activity_without_a_box_is_described(typologies: tuple[str, ...], description: str) -> None:
    result = _file(_details(), typologies=typologies)
    assert result.classifications == [{"type_id": "9", "subtype_id": "9999", "meaning": description}]
    assert result.filing_readiness == "EFILING_SUBMISSION_READY"


# The narrative

@pytest.mark.parametrize("length", [1, 3999, 4000, 4001, 8000, 19_000])
def test_a_narrative_is_cut_without_losing_a_letter(length: int) -> None:
    text = ("word " * 5000)[:length].strip()
    blocks = chunk_narrative_for_fincen(text)
    assert "".join(blocks) == text
    assert all(len(block) <= 4000 and block == block.strip() for block in blocks)


def test_line_breaks_become_spaces_because_fincen_takes_none() -> None:
    """Guide, section 3.2: "must not include non-printable characters, such as carriage returns, line feeds, and tabs"."""
    assert chunk_narrative_for_fincen(" One.\r\n\r\n  Two.\tThree.\u2028Four. ") == ["One. Two. Three. Four."]
    with pytest.raises(ValueError, match="empty"):
        chunk_narrative_for_fincen(" \n\t ")


# Rules a file from elsewhere can break

def _set(path: str, value: str) -> Callable[[ET.Element], None]:
    def change(root: ET.Element) -> None:
        node = root.find("/".join(_q(part) if part != "." else part for part in path.split("/")))
        assert node is not None, path
        node.text = value

    return change


def _party_child(kind: str, name: str, value: str, place: int) -> Callable[[ET.Element], None]:
    def change(root: ET.Element) -> None:
        for party in root.iter(_q("Party")):
            if party.findtext(_q("ActivityPartyTypeCode")) == kind:
                node = ET.Element(_q(name))
                node.text = value
                party.insert(place, node)
                return
        raise AssertionError(kind)

    return change


def _drop_party(kind: str) -> Callable[[ET.Element], None]:
    def change(root: ET.Element) -> None:
        activity = root.find(_q("Activity"))
        assert activity is not None
        for party in activity.findall(_q("Party")):
            if party.findtext(_q("ActivityPartyTypeCode")) == kind:
                activity.remove(party)

    return change


@pytest.mark.parametrize(
    ("change", "words"),
    [
        (_party_child("35", "PrimaryRegulatorTypeCode", "4", 1), "does not belong to this party"),
        (_party_child("30", "NoKnownAccountInvolvedIndicator", "Y", 1), "does not belong to this party"),
        (_drop_party("8"), "contact office"),
        (_set("Activity/FilingDateText", "19991231"), "1 January 2000"),
        (_set("Activity/FilingDateText", "20260230"), "1 January 2000"),
        (_set("Activity/SuspiciousActivity/SuspiciousActivityClassification/SuspiciousActivityTypeID", "8"), "does not belong to type 8"),
        (_set("Activity/Party/Address/RawCountryCodeText", "ZZ"), "not a country code"),
        (_set("Activity/Party/Address/RawStateCodeText", "ZZ"), "not a code of a state"),
        (_set("Activity/Party/Address/RawZIPCode", "90001-12"), "letters and digits"),
        (_set("Activity/Party/PartyIdentification/PartyIdentificationTypeCode", "2"), "type 2 does not belong"),
        (_set("Activity/ActivityNarrativeInformation/ActivityNarrativeText", "one\ntwo"), "line break"),
        (_set("Activity/ActivityNarrativeInformation/ActivityNarrativeText", "one "), "starts or ends with a space"),
    ],
)
def test_a_file_that_breaks_a_written_rule_is_never_valid(change: Callable[[ET.Element], None], words: str) -> None:
    root = ET.fromstring(_file(_details()).xml_bytes)
    assert broken_rules(root) == []
    change(root)
    assert any(words in line for line in broken_rules(root)), broken_rules(root)
    assert not validate_fincen_sar_xml(ET.tostring(root, encoding="utf-8")).valid


@pytest.mark.parametrize(
    ("old", "new", "words"),
    [
        (b'<?xml version="1.0" encoding="UTF-8"?>\n', b"", "does not start with"),
        (b"fc2:", b"x:", "do not start with fc2"),
        (b"xsi:schemaLocation", b"xsi:noNamespaceSchemaLocation", "does not belong here"),
    ],
)
def test_a_file_fincen_would_refuse_for_its_first_lines_is_not_ready(old: bytes, new: bytes, words: str) -> None:
    xml = _file(_details()).xml_bytes.replace(old, new).replace(b"xmlns:fc2=", b"xmlns:x=" if new == b"x:" else b"xmlns:fc2=")
    check = validate_fincen_sar_xml(xml)
    assert check.filing_readiness != "EFILING_SUBMISSION_READY"
    assert any(words in line for line in (*check.placeholder_warnings, *check.errors))


def test_two_sars_in_one_file_are_told_apart() -> None:
    root = ET.fromstring(_file(_details(contact_office_phone=None)).xml_bytes)
    first = root.find(_q("Activity"))
    assert first is not None
    root.append(copy.deepcopy(first))
    lines = still_missing(root, dt.date(2030, 1, 1))
    assert [line.split(",")[0] for line in lines] == ["SAR 1", "SAR 2"]
    assert any("Duplicate @SeqNum" in line for line in schema_errors(root))


def test_small_helpers() -> None:
    assert [is_made_up_number(n) for n in ("123456789", "012345678", "111111111", "660623559", "98-7654321")] == [True, True, True, False, False]
    person = _file(_details(subjects={"E-PERSON": PERSON}), subject="E-PERSON")
    parties = [p for p in ET.fromstring(person.xml_bytes).iter(_q("Party")) if p.findtext(_q("ActivityPartyTypeCode")) == "33"]
    assert [legal_name(p) for p in parties] == ["Janice Q Mann Jr"]
    assert abs((fincen_today() - dt.datetime.now(dt.UTC).date()).days) <= 1
