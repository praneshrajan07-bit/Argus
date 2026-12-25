"""FinCEN SAR filing (EFilingBatchXML / SARX): writes the file and checks it.

The file follows FinCEN's BSA E-Filing XML schema 2.0 and the FinCEN SAR XML Schema User Guide, version 1.6:
  - `fincen_schema` checks the shape against FinCEN's own schema, `fincen_rules` checks the written rules.
  - "Ready" (`EFILING_SUBMISSION_READY`) means that both find nothing wrong and nothing missing. It cannot mean that
    FinCEN takes the file: FinCEN's own system has the last word.
  - The bank has to state what the transaction records do not hold, such as the subject's address. ARGUS never writes
    "unknown" on its own, because that is a statement to FinCEN. What nobody stated stays empty and keeps the file a draft.
  - Amounts are rounded up to whole dollars, as FinCEN asks. The exact total stays in the reconciliation data.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import re
import unicodedata
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, fields
from decimal import ROUND_CEILING, Decimal
from pathlib import Path
from typing import Any, Literal
from zoneinfo import ZoneInfo

from .canonical import (
    CanonicalError,
    decimal_string,
    decode_safe_xml_text,
    exact_sum,
    loads_strict_json,
    parse_utc_timestamp,
)
from .completeness import convert_amount_to_usd_exact
from .fincen_rules import (
    ALIEN_CARD,
    BRANCH,
    CONTACT,
    CONTROL_CODE,
    DRIVERS_LICENSE,
    EIN,
    FILER,
    FOREIGN_TIN,
    HOLDER,
    OFFICE,
    OTHER_DOCUMENT,
    PASSPORT,
    PLACE,
    RSSD,
    SSN,
    SUBJECT,
    TIN,
    TRANSMITTER,
    broken_rules,
    kind_of,
    labelled_parties,
    legal_name,
    party_gaps,
    side_notes,
    still_missing,
)
from .fincen_schema import FINCEN_NS as FINCEN_NS
from .fincen_schema import XSI_NS, schema_errors
from .fincen_tables import ACTIVITY_SUBTYPES
from .ledger import CanonicalLedger, EntityRecord
from .proposer import ProposedInvestigation

FINCEN_SCHEMA_LOCATION = "www.fincen.gov/base https://www.fincen.gov/base/EFL_SARXBatchSchema.xsd"
NON_FILING_DRAFT_WATERMARK_PREFIX = "ARGUS_NON_FILING_DRAFT_EXCEPTION"
_XML_DECLARATION = '<?xml version="1.0" encoding="UTF-8"?>'

MAX_NARRATIVE_BLOCK_CHARS = 4000
MAX_NARRATIVE_BLOCKS = 5
MAX_NARRATIVE_TOTAL_CHARS = MAX_NARRATIVE_BLOCK_CHARS * MAX_NARRATIVE_BLOCKS
MAX_FINCEN_ACCOUNT_NUMBER_CHARS = 40
MAX_FINCEN_ELECTRONIC_ADDRESS_CHARS = 517
MAX_FINCEN_NAME_CHARS = 150

_EVM_WALLET_RE = re.compile(r"^0[xX][0-9a-fA-F]{40}$")
_TRUNCATED_EVM_WALLET_RE = re.compile(r"^0[xX][0-9a-fA-F]{38}$")
_BECH32_WALLET_RE = re.compile(r"^(?:bc1|tb1)[a-zA-Z0-9]{25,87}$")
_CVC_PREFIX_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]{40}|(?:bc1|tb1)[a-zA-Z0-9]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|T[1-9A-HJ-NP-Za-km-z]{33})$")
_PRIOR_DOC_NUM_RE = re.compile(r"^[0-9]{14}$")
_CUMULATIVE_WHOLE_USD_RE = re.compile(r"^[1-9][0-9]{0,14}$")
UNKNOWN_PRIOR_DOCUMENT_NUMBER = "00000000000000"
FinCENFilingReadiness = Literal["EFILING_SUBMISSION_READY", "DRAFT_PLACEHOLDER_TIN", "DRAFT_INCOMPLETE"]


def fincen_today() -> dt.date:
    """The date in Washington. FinCEN refuses a filing date in the future, and evening there is already tomorrow in UTC."""
    return dt.datetime.now(ZoneInfo("America/New_York")).date()


def is_digital_wallet_address(identifier: str) -> bool:
    """Return True when an account identifier is an on-chain CVC/stablecoin wallet address."""
    clean = identifier.strip()
    return bool(_EVM_WALLET_RE.fullmatch(clean) or _BECH32_WALLET_RE.fullmatch(clean) or _CVC_PREFIX_RE.fullmatch(clean))


def validate_fincen_ip_address(raw_ip: str) -> str:
    """Validate IPv4 (first octet 1..255 per FinCEN XML 2.0) or IPv6 address strictly via stdlib `ipaddress`."""
    clean = raw_ip.strip()
    if not clean or any(ch in clean for ch in ("\r", "\n", "\t", " ")):
        raise ValueError(f"Invalid FinCEN ActivityIPAddress value: {raw_ip!r}")
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4/IPv6 address for FinCEN ActivityIPAddress: {raw_ip!r}") from exc
    if isinstance(addr, ipaddress.IPv4Address) and int(addr.packed[0]) == 0:
        raise ValueError(
            f"FinCEN SAR XML 2.0 requires IPv4 first octet in 1..255, got {clean!r}"
        )
    return str(addr)


@dataclass(frozen=True)
class FinCENIPAddressIndicator:
    """Structured FinCEN SAR XML 2.0 `<fc2:ActivityIPAddress>` indicator."""

    ip_address: str
    timestamp_utc: str | None = None


@dataclass(frozen=True)
class FinCENCyberEventIndicator:
    """Item 44 of the SAR. The codes are in `fincen_tables.CYBER_INDICATORS`: 5 is a port, 8 a suspicious IP address."""

    event_type_code: str
    event_value_text: str
    event_timestamp_utc: str | None = None
    other_type_text: str | None = None


# The box under items 32 to 42 that a typology belongs in. `fincen_tables.ACTIVITY_SUBTYPES` names every box.
_BELOW_CTR = ("1", "114")  # Structuring: transaction(s) below CTR threshold
_MANY_ACCOUNTS = ("8", "807")  # Money laundering: suspicious use of multiple accounts
_OTHER_ACTIVITY = ("9", "9999")  # Other suspicious activities: other, with a description
TYPOLOGY_TO_FINCEN_CLASSIFICATION: dict[str, tuple[str, str]] = {
    "STRUCTURING": _BELOW_CTR,
    "SMURFING": _BELOW_CTR,
    "LAYERING": _MANY_ACCOUNTS,
    "FAN-IN": _MANY_ACCOUNTS,
    "FAN_IN": _MANY_ACCOUNTS,
    "FAN-OUT": _MANY_ACCOUNTS,
    "FAN_OUT": _MANY_ACCOUNTS,
    "CYCLE": _MANY_ACCOUNTS,
    "SCATTER-GATHER": _MANY_ACCOUNTS,
    "GATHER-SCATTER": _MANY_ACCOUNTS,
    "GATHER_SCATTER": _MANY_ACCOUNTS,
    "STACK": _MANY_ACCOUNTS,
    "BIPARTITE": _MANY_ACCOUNTS,
    "RANDOM": _MANY_ACCOUNTS,
    "WIRE_FRAUD": ("3", "312"),  # Fraud: wire transfer
    "TERRORIST_FINANCING": ("7", "701"),  # Terrorist financing: known or suspected terrorist/terrorist organization
    "OTHER_SUSPICIOUS": _OTHER_ACTIVITY,
}

# Names a person can write in the bank's file of details, and FinCEN's code for each.
REGULATOR_CODES = {
    "FEDERAL_RESERVE": "1", "FDIC": "2", "NCUA": "3", "OCC": "4", "SEC": "6", "IRS": "7", "CFTC": "9", "FHFA": "13",
    "NOT_APPLICABLE": "99",
}
INSTITUTION_TYPE_CODES = {
    "CASINO": "1", "DEPOSITORY": "2", "INSURANCE": "3", "MSB": "4", "SECURITIES_FUTURES": "5", "LOAN_OR_FINANCE": "11",
    "HOUSING_GSE": "12", "OTHER": "999",
}
TAXPAYER_NUMBER_CODES = {"EIN": EIN, "SSN_ITIN": SSN, "FOREIGN": FOREIGN_TIN}
DOCUMENT_CODES = {
    "DRIVERS_LICENSE": DRIVERS_LICENSE, "PASSPORT": PASSPORT, "ALIEN_REGISTRATION": ALIEN_CARD, "OTHER": OTHER_DOCUMENT,
}


def _code(value: str | None, codes: Mapping[str, str], what: str) -> str | None:
    """FinCEN's code for a name such as OCC. The code itself is fine too."""
    if value is None:
        return None
    clean = value.strip().upper().replace(" ", "_")
    if clean in codes:
        return codes[clean]
    if clean in codes.values():
        return clean
    raise ValueError(f"{what} {value!r} is not known. Use one of: {', '.join(codes)}")


def _strict_fields(kind: type[Any], data: Any, where: str) -> dict[str, Any]:
    """The entries of a JSON object, or an error that names what is wrong with it."""
    if not isinstance(data, Mapping):
        raise ValueError(f"{where} must be a JSON object")
    known = {entry.name for entry in fields(kind)}
    unknown = sorted(str(key) for key in data if key not in known)
    if unknown:
        raise ValueError(f"Unknown {where} field(s) rejected: {unknown}")
    for key, value in data.items():
        if isinstance(value, float):
            raise ValueError(f"Binary float rejected for {where}.{key}; use an exact string")
    return {str(key): value for key, value in data.items() if value is not None}


def _texts(kind: type[Any], given: Mapping[str, Any], where: str) -> dict[str, Any]:
    """The plain text and yes-or-no entries of an object, each checked for its kind."""
    found: dict[str, Any] = {}
    for entry in fields(kind):
        value = given.get(entry.name)
        if value is None:
            continue
        if entry.type in ("str", "str | None"):
            if isinstance(value, bool) or not isinstance(value, (str, int)):
                raise ValueError(f"{where}.{entry.name} must be text in quotes")
            found[entry.name] = str(value).strip()
        elif entry.type in ("bool", "bool | None"):
            if not isinstance(value, bool):
                raise ValueError(f"{where}.{entry.name} must be true or false, without quotes")
            found[entry.name] = value
    return found


@dataclass(frozen=True)
class FilingAddress:
    """An address as FinCEN takes it: one field for each part, two letters for the country, a code for the state."""

    street: str | None = None
    city: str | None = None
    state: str | None = None
    postal_code: str | None = None
    country: str | None = None

    @classmethod
    def from_dict(cls, data: Any, where: str = "address") -> FilingAddress:
        return data if isinstance(data, FilingAddress) else cls(**_texts(cls, _strict_fields(cls, data, where), where))


_ADDRESS_UNKNOWNS = ("street", "city", "state", "postal_code", "country")
_SUBJECT_UNKNOWNS = frozenset({
    "last_name", "first_name", "address", *_ADDRESS_UNKNOWNS, "taxpayer_number", "document", "birth_date", "sex", "everything",
})


@dataclass(frozen=True)
class SubjectDetails:
    """What the bank knows about a subject and the transaction records do not hold (items 4 to 19 and 27 of the SAR).

    `unknown` lists what the bank does not know. "address" stands for all five parts of it, "everything" for item 3b:
    all critical subject information is unavailable. That list is the bank's statement to FinCEN.
    """

    last_name: str | None = None
    first_name: str | None = None
    middle_name: str | None = None
    suffix: str | None = None
    is_organization: bool | None = None
    address: FilingAddress | None = None
    taxpayer_number: str | None = None
    taxpayer_number_type: str | None = None
    document_type: str | None = None
    document_number: str | None = None
    document_country: str | None = None
    document_state: str | None = None
    document_description: str | None = None
    birth_date: str | None = None
    sex: str | None = None
    no_account_involved: bool = False
    unknown: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        strange = sorted(set(self.unknown) - _SUBJECT_UNKNOWNS)
        if strange:
            raise ValueError(f"'unknown' cannot name {strange}. It can name: {', '.join(sorted(_SUBJECT_UNKNOWNS))}")
        given = {entry.name for entry in fields(self) if entry.name != "unknown" and getattr(self, entry.name) not in (None, False)}
        if self.document_number or self.document_type:
            given.add("document")
        if self.address is not None:
            given |= {part for part in _ADDRESS_UNKNOWNS if getattr(self.address, part)}
        both = sorted(given & set(self.unknown))
        if both or ("everything" in self.unknown and given - {"no_account_involved"}):
            raise ValueError(f"given and also marked as unknown: {both or sorted(given - {'no_account_involved'})}")
        if self.sex is not None and self.sex.upper() not in ("FEMALE", "MALE"):
            raise ValueError("sex must be FEMALE or MALE, or stand in 'unknown'")
        _code(self.taxpayer_number_type, TAXPAYER_NUMBER_CODES, "taxpayer_number_type")
        _code(self.document_type, DOCUMENT_CODES, "document_type")

    @classmethod
    def from_dict(cls, data: Any, where: str = "subject") -> SubjectDetails:
        if isinstance(data, SubjectDetails):
            return data
        given = _strict_fields(cls, data, where)
        found = _texts(cls, given, where)
        if "address" in given:
            found["address"] = FilingAddress.from_dict(given["address"], f"{where}.address")
        listed = given.get("unknown", ())
        if not isinstance(listed, (list, tuple)) or not all(isinstance(entry, str) for entry in listed):
            raise ValueError(f"{where}.unknown must be a list of field names")
        return cls(**found, unknown=tuple(listed))


@dataclass(frozen=True)
class FilingInstitutionConfig:
    """What the bank has to state once for all its filings, and about each subject.

    Parties of the file: the transmitter (35) with its contact (37), the filing institution (30) with the office FinCEN
    can call (8), the institution where the activity took place (34), and the subjects (33). A field that nobody filled in
    stays out of the file and keeps it a draft; `efiling_readiness_issues` lists what is missing.
    """

    transmitter_name: str = "ARGUS DRAFT TRANSMITTER (UNFILED)"
    transmitter_tin: str = "000000000"
    transmitter_contact_name: str = "BSA Compliance Officer"
    transmitter_address: FilingAddress | None = None
    transmitter_phone: str | None = None
    # FinCEN gives every filer the same code for real filings. "TBSATEST" is the code for its test system.
    transmitter_control_code: str = "PBSA8180"
    filing_institution_name: str = "ARGUS DRAFT INSTITUTION (UNFILED)"
    filing_institution_tin: str = "000000000"
    filing_institution_tin_type: str = "EIN"
    filing_institution_address: FilingAddress | None = None
    filing_institution_regulator: str | None = None
    filing_institution_type: str | None = None
    filing_institution_subtype: str | None = None
    filing_institution_type_description: str | None = None
    contact_office_name: str = "ARGUS DRAFT CONTACT OFFICE (UNFILED)"
    contact_office_phone: str | None = None
    contact_office_phone_extension: str | None = None
    activity_institution_name: str = "ARGUS DRAFT BRANCH (UNFILED)"
    # True when the activity took place at the filing institution itself: its details then count for both.
    activity_at_filing_institution: bool = False
    activity_institution_tin: str | None = None
    activity_institution_tin_type: str = "EIN"
    activity_institution_address: FilingAddress | None = None
    activity_institution_regulator: str | None = None
    activity_institution_type: str | None = None
    activity_institution_subtype: str | None = None
    activity_institution_type_description: str | None = None
    activity_institution_rssd: str | None = None
    branch_address: FilingAddress | None = None
    branch_rssd: str | None = None
    no_branch_involved: bool = False
    # The taxpayer number of each other bank that holds one of the subject's accounts, by its `bank_id` in the records.
    account_bank_tins: Mapping[str, str] = field(default_factory=dict)
    # What the bank knows about each subject, by the subject's id in the records.
    subjects: Mapping[str, SubjectDetails] = field(default_factory=dict)
    filing_date_yyyymmdd: str | None = None
    is_continuing_activity: bool = False
    is_corrects_amends: bool = False
    is_joint_report: bool = False
    prior_document_number: str | None = None
    prior_cumulative_usd: str | Decimal | None = None
    activity_ip_addresses: tuple[FinCENIPAddressIndicator, ...] = ()
    cyber_event_indicators: tuple[FinCENCyberEventIndicator, ...] = ()

    def __post_init__(self) -> None:
        for name in ("filing_institution_regulator", "activity_institution_regulator"):
            _code(getattr(self, name), REGULATOR_CODES, name)
        for name in ("filing_institution_type", "activity_institution_type"):
            _code(getattr(self, name), INSTITUTION_TYPE_CODES, name)
        for name in ("filing_institution_tin_type", "activity_institution_tin_type"):
            _code(getattr(self, name), TAXPAYER_NUMBER_CODES, name)

    def efiling_readiness_issues(self) -> tuple[str, ...]:
        """What the bank's own part of the file still lacks before FinCEN would take it without a complaint."""
        activity = ET.Element(_q("Activity"))
        _write_institutions(_Writer(), activity, self)
        return tuple(gap for label, party in labelled_parties(activity) for gap in party_gaps(party, label))

    def is_efiling_submission_ready(self) -> bool:
        """Return True iff nothing is missing in the bank's own part of the file. The subjects have their own part."""
        return len(self.efiling_readiness_issues()) == 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FilingInstitutionConfig:
        """Strictly parse a `FilingInstitutionConfig` mapping, forbidding unknown keys and binary floats."""
        name = cls.__name__
        given = _strict_fields(cls, data, name)
        found = _texts(cls, given, name)
        for key in ("transmitter_tin", "filing_institution_tin", "activity_institution_tin"):
            if key in found:
                found[key] = found[key].replace("-", "")
        if "prior_cumulative_usd" in given:
            found["prior_cumulative_usd"] = str(given["prior_cumulative_usd"])
        for key in ("transmitter_address", "filing_institution_address", "activity_institution_address", "branch_address"):
            if key in given:
                found[key] = FilingAddress.from_dict(given[key], f"{name}.{key}")
        for key in ("account_bank_tins", "subjects"):
            if not isinstance(given.get(key, {}), Mapping):
                raise ValueError(f"{name}.{key} must be a JSON object")
        found["account_bank_tins"] = {str(bank): str(tin).replace("-", "") for bank, tin in given.get("account_bank_tins", {}).items()}
        found["subjects"] = {
            str(subject): SubjectDetails.from_dict(details, f"{name}.subjects.{subject}")
            for subject, details in given.get("subjects", {}).items()
        }
        found["activity_ip_addresses"] = tuple(map(_ip_indicator, _listed(given, "activity_ip_addresses")))
        found["cyber_event_indicators"] = tuple(map(_cyber_indicator, _listed(given, "cyber_event_indicators")))
        return cls(**found)


def sample_filing_details(bank_name: str, *subject_ids: str) -> dict[str, Any]:
    """The details of an invented bank and its subjects, complete enough for a SAR that FinCEN's rules find nothing wrong with.

    Every name, number and address is made up. The taxpayer number is the one FinCEN uses in its own examples.
    """
    address = {"street": "100 Example Street", "city": "Anytown", "state": "CA", "postal_code": "90001", "country": "US"}
    return {
        "transmitter_name": bank_name,
        "transmitter_tin": "660623559",
        "transmitter_address": address,
        "transmitter_phone": "5305550100",
        "transmitter_contact_name": "BSA Compliance Officer",
        "filing_institution_name": bank_name,
        "filing_institution_tin": "660623559",
        "filing_institution_address": address,
        "filing_institution_regulator": "OCC",
        "filing_institution_type": "DEPOSITORY",
        "contact_office_name": "BSA Department",
        "contact_office_phone": "5305550101",
        "activity_institution_name": bank_name,
        "activity_at_filing_institution": True,
        "no_branch_involved": True,
        "subjects": {
            subject_id: {
                "is_organization": True,
                "address": {**address, "street": "200 Example Street"},
                "unknown": ["taxpayer_number", "document"],
            }
            for subject_id in subject_ids
        },
    }


def _listed(given: Mapping[str, Any], key: str) -> Sequence[Any]:
    entries = given.get(key, ())
    if not isinstance(entries, (list, tuple)):
        raise ValueError(f"{key} must be a list")
    return entries


def _ip_indicator(entry: Any) -> FinCENIPAddressIndicator:
    if isinstance(entry, FinCENIPAddressIndicator):
        return entry
    if isinstance(entry, str):
        return FinCENIPAddressIndicator(ip_address=validate_fincen_ip_address(entry))
    if isinstance(entry, Mapping):
        return FinCENIPAddressIndicator(
            ip_address=validate_fincen_ip_address(str(entry["ip_address"])),
            timestamp_utc=str(entry["timestamp_utc"]) if entry.get("timestamp_utc") else None,
        )
    raise ValueError("activity_ip_addresses entries must be IP strings or {ip_address, timestamp_utc?} objects")


def _cyber_indicator(entry: Any) -> FinCENCyberEventIndicator:
    if isinstance(entry, FinCENCyberEventIndicator):
        return entry
    if not isinstance(entry, Mapping):
        raise ValueError("cyber_event_indicators entries must be JSON objects")
    return FinCENCyberEventIndicator(
        event_type_code=str(entry["event_type_code"]),
        event_value_text=str(entry["event_value_text"]),
        event_timestamp_utc=str(entry["event_timestamp_utc"]) if entry.get("event_timestamp_utc") else None,
        other_type_text=str(entry["other_type_text"]) if entry.get("other_type_text") else None,
    )


def load_filing_institution_config(
    source: FilingInstitutionConfig | Mapping[str, Any] | Path | str,
) -> FilingInstitutionConfig:
    """Load and validate a `FilingInstitutionConfig` from an instance, mapping, or JSON file path."""
    if isinstance(source, FilingInstitutionConfig):
        return source
    if isinstance(source, Mapping):
        return FilingInstitutionConfig.from_dict(source)
    p = Path(source)
    raw = loads_strict_json(p.read_bytes())
    if not isinstance(raw, dict):
        raise ValueError(f"FilingInstitutionConfig file {p.name} must contain a JSON object")
    return FilingInstitutionConfig.from_dict(raw)


@dataclass(frozen=True)
class FinCENCompilationResult:
    xml_bytes: bytes
    exact_usd_total: str
    fincen_whole_dollar_usd: str
    rounding_delta_usd: str
    narrative_block_count: int
    classifications: list[dict[str, str]]
    fx_conversions: dict[str, dict[str, str]] = field(default_factory=dict)
    unconverted_currencies: list[str] = field(default_factory=list)
    digital_wallet_addresses: list[str] = field(default_factory=list)
    ip_indicator_count: int = 0
    cyber_indicator_count: int = 0
    prior_document_number: str | None = None
    cumulative_whole_dollar_usd: str | None = None
    filing_readiness: FinCENFilingReadiness = "DRAFT_PLACEHOLDER_TIN"
    placeholder_warnings: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    def reconciliation_metadata(self) -> dict[str, Any]:
        meta: dict[str, Any] = {
            "exact_usd_total": self.exact_usd_total,
            "fincen_whole_dollar_usd": self.fincen_whole_dollar_usd,
            "rounding_delta_usd": self.rounding_delta_usd,
            "rounding_rule": "FINCEN_WHOLE_DOLLAR_CEILING",
            "narrative_block_count": self.narrative_block_count,
            "classifications": self.classifications,
            "filing_readiness": self.filing_readiness,
        }
        if self.placeholder_warnings:
            meta["placeholder_warnings"] = list(self.placeholder_warnings)
        if self.notes:
            meta["notes"] = list(self.notes)
        if self.fx_conversions:
            meta["fx_conversions"] = {k: dict(v) for k, v in sorted(self.fx_conversions.items())}
        if self.unconverted_currencies:
            meta["unconverted_currencies"] = list(self.unconverted_currencies)
        if self.digital_wallet_addresses:
            meta["digital_wallet_addresses"] = list(self.digital_wallet_addresses)
        if self.ip_indicator_count:
            meta["ip_indicator_count"] = self.ip_indicator_count
        if self.cyber_indicator_count:
            meta["cyber_indicator_count"] = self.cyber_indicator_count
        if self.prior_document_number is not None:
            meta["prior_document_number"] = self.prior_document_number
        if self.cumulative_whole_dollar_usd is not None:
            meta["cumulative_whole_dollar_usd"] = self.cumulative_whole_dollar_usd
        return meta


def compute_fincen_usd_total(
    computed_totals_by_currency: Mapping[str, str],
    *,
    fx_rates_to_usd: Mapping[str, str | Decimal] | None = None,
) -> tuple[Decimal, dict[str, dict[str, str]], list[str]]:
    """Compute exact USD suspicious total for FinCEN SAR XML 2.0 from verified per-currency totals.

    When `fx_rates_to_usd` is `None`, only native `"USD"` totals are counted (never inventing FX rates).
    When `fx_rates_to_usd` is supplied (e.g., pinned by `BankPolicyPack.fx_rates_to_usd`), converts
    known foreign/convertible-virtual currencies (such as `USDC`, `PYUSD`, `EUR`, `GBP`, `BTC`) to
    exact USD per FinCEN BSA E-Filing foreign-currency rules, recording conversion provenance.
    """
    parts: list[Decimal] = []
    fx_conversions: dict[str, dict[str, str]] = {}
    unconverted: list[str] = []

    norm_rates: dict[str, str] | None = None
    if fx_rates_to_usd is not None:
        norm_rates = {}
        for k, v in fx_rates_to_usd.items():
            ck = str(k).strip().upper()
            raw_v = decimal_string(v) if isinstance(v, Decimal) else str(v).strip()
            try:
                rv_dec = Decimal(raw_v)
            except Exception as exc:
                raise ValueError(f"Invalid FX rate for currency '{ck}': {raw_v!r}") from exc
            if not rv_dec.is_finite() or rv_dec <= 0:
                raise ValueError(f"FX rate for currency '{ck}' must be strictly positive, got {raw_v!r}")
            canon_v = decimal_string(rv_dec)
            if ck in norm_rates and norm_rates[ck] != canon_v:
                raise ValueError(
                    f"Conflicting duplicate FX rates for currency '{ck}': {norm_rates[ck]} vs {canon_v}"
                )
            norm_rates[ck] = canon_v

    # Aggregate case-variant currency keys (e.g. "EUR" + "eur") before conversion
    agg_totals: dict[str, list[Decimal]] = {}
    for raw_cur in sorted(computed_totals_by_currency):
        cur = str(raw_cur).strip().upper()
        amt = Decimal(str(computed_totals_by_currency[raw_cur]))
        if amt <= 0:
            continue
        agg_totals.setdefault(cur, []).append(amt)

    for cur in sorted(agg_totals):
        amt = exact_sum(agg_totals[cur])
        if cur == "USD":
            parts.append(amt)
            continue
        if norm_rates is None:
            unconverted.append(cur)
            continue
        usd_eq = convert_amount_to_usd_exact(amt, cur, norm_rates)
        if usd_eq is None:
            unconverted.append(cur)
            continue
        parts.append(usd_eq)
        fx_conversions[cur] = {
            "source_amount": decimal_string(amt),
            "rate_to_usd": norm_rates[cur],
            "usd_equivalent": decimal_string(usd_eq),
        }

    return exact_sum(parts), fx_conversions, sorted(set(unconverted))


@dataclass(frozen=True)
class FinCENXMLValidationResult:
    """`errors` are breaks of FinCEN's schema or rules, or differences from the bank's records.

    `placeholder_warnings` is what a person still has to add before the file can be filed, `notes` what FinCEN takes as it
    is although a person may want to look at it. `filing_readiness` is EFILING_SUBMISSION_READY only when the first two
    lists are empty.
    """

    valid: bool
    errors: list[str] = field(default_factory=list)
    party_type_codes: list[str] = field(default_factory=list)
    total_suspicious_amount: str | None = None
    narrative_blocks: int = 0
    narrative_total_chars: int = 0
    filing_readiness: FinCENFilingReadiness = "DRAFT_PLACEHOLDER_TIN"
    placeholder_warnings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "errors": self.errors,
            "party_type_codes": self.party_type_codes,
            "total_suspicious_amount": self.total_suspicious_amount,
            "narrative_blocks": self.narrative_blocks,
            "narrative_total_chars": self.narrative_total_chars,
            "filing_readiness": self.filing_readiness,
            "placeholder_warnings": list(self.placeholder_warnings),
            "notes": list(self.notes),
        }


def fincen_whole_dollar_ceiling(exact_amount: Decimal) -> Decimal:
    """Apply FinCEN BSA E-Filing rule: round fractional dollar amounts UP to next whole dollar."""
    if exact_amount <= 0:
        return Decimal("0")
    return exact_amount.to_integral_value(rounding=ROUND_CEILING)


_UNPRINTABLE = "\x00-\x1f\x7f-\x9f\u2028\u2029"
_LINE_BREAKS = re.compile(f" *[{_UNPRINTABLE}][ {_UNPRINTABLE}]*")


def _one_line(text: str) -> str:
    """The text without line breaks, tabs and spaces around it. FinCEN's guide (section 3.2) allows none of them."""
    return _LINE_BREAKS.sub(" ", text).strip()


def chunk_narrative_for_fincen(narrative: str) -> list[str]:
    """The narrative on one line, in at most 5 blocks of at most 4,000 characters each. Put together, nothing is lost.

    No block may start or end with a space, so a cut that would fall on a space moves back into the word before it.
    """
    text = _one_line(narrative)
    if not text:
        raise ValueError("FinCEN SAR narrative cannot be empty")
    if len(text) > MAX_NARRATIVE_TOTAL_CHARS:
        raise ValueError(
            f"Narrative length ({len(text)}) exceeds FinCEN SAR XML 2.0 limit ({MAX_NARRATIVE_TOTAL_CHARS} chars)"
        )
    blocks: list[str] = []
    while text:
        end = min(len(text), MAX_NARRATIVE_BLOCK_CHARS)
        while 0 < end < len(text) and " " in text[end - 1 : end + 1]:
            end -= 1
        if end == 0 or len(blocks) == MAX_NARRATIVE_BLOCKS:
            raise ValueError(f"The narrative does not fit into {MAX_NARRATIVE_BLOCKS} blocks; shorten it by a few words")
        blocks.append(text[:end])
        text = text[end:]
    return blocks


def _q(tag: str) -> str:
    return f"{{{FINCEN_NS}}}{tag}"


class _Writer:
    """Adds the numbered groups of the file. FinCEN wants every number to stand once in the whole file."""

    def __init__(self) -> None:
        self.last = 0

    def group(self, parent: ET.Element, name: str) -> ET.Element:
        self.last += 1
        return ET.SubElement(parent, _q(name), {"SeqNum": str(self.last)})


def _put(parent: ET.Element, name: str, value: str | None) -> None:
    """Write one field. Without a value the field stays out of the file."""
    clean = _one_line(value or "")
    if clean:
        ET.SubElement(parent, _q(name)).text = clean


def _mark(parent: ET.Element, name: str, yes: bool) -> None:
    _put(parent, name, "Y" if yes else None)


def _name_text(name: str | None) -> str:
    clean = _one_line(name or "")
    if len(clean) > MAX_FINCEN_NAME_CHARS:
        raise ValueError(f"The name {clean[:40]!r}… has {len(clean)} characters; FinCEN takes at most {MAX_FINCEN_NAME_CHARS}")
    return clean


def _party(writer: _Writer, activity: ET.Element, kind: str) -> ET.Element:
    party = writer.group(activity, "Party")
    _put(party, "ActivityPartyTypeCode", kind)
    return party


def _write_name(writer: _Writer, party: ET.Element, name: str | None) -> None:
    group = writer.group(party, "PartyName")
    _put(group, "PartyNameTypeCode", "L")
    _put(group, "RawPartyFullName", _name_text(name))


def _write_address(writer: _Writer, party: ET.Element, address: FilingAddress | None, unknown: frozenset[str] = frozenset()) -> None:
    if address is None and not unknown:
        return
    given = address or FilingAddress()
    group = writer.group(party, "Address")
    _mark(group, "CityUnknownIndicator", "city" in unknown)
    _mark(group, "CountryCodeUnknownIndicator", "country" in unknown)
    _put(group, "RawCityText", given.city)
    _put(group, "RawCountryCodeText", (given.country or "").upper())
    _put(group, "RawStateCodeText", (given.state or "").upper())
    _put(group, "RawStreetAddress1Text", given.street)
    _put(group, "RawZIPCode", re.sub(r"[\s.-]", "", given.postal_code or "").upper())
    _mark(group, "StateCodeUnknownIndicator", "state" in unknown)
    _mark(group, "StreetAddressUnknownIndicator", "street" in unknown)
    _mark(group, "ZIPCodeUnknownIndicator", "postal_code" in unknown)


def _write_phone(writer: _Writer, party: ET.Element, number: str | None, extension: str | None = None) -> None:
    digits = re.sub(r"[\s().+/-]", "", number or "")
    if digits:
        group = writer.group(party, "PhoneNumber")
        _put(group, "PhoneNumberExtensionText", extension)
        _put(group, "PhoneNumberText", digits)


def _write_number(writer: _Writer, party: ET.Element, number: str | None, code: str | None) -> None:
    clean = re.sub(r"[\s.-]", "", number or "")
    if clean:
        group = writer.group(party, "PartyIdentification")
        _put(group, "PartyIdentificationNumberText", clean)
        _put(group, "PartyIdentificationTypeCode", code)


def _write_institution_type(writer: _Writer, party: ET.Element, kind: str | None, subtype: str | None, description: str | None) -> None:
    if kind is None:
        return
    group = writer.group(party, "OrganizationClassificationTypeSubtype")
    _put(group, "OrganizationSubtypeID", subtype)
    _put(group, "OrganizationTypeID", kind)
    _put(group, "OtherOrganizationSubTypeText", description if (subtype or "").endswith("999") else None)
    _put(group, "OtherOrganizationTypeText", description if kind == INSTITUTION_TYPE_CODES["OTHER"] else None)


def _write_institutions(writer: _Writer, activity: ET.Element, inst: FilingInstitutionConfig) -> None:
    """The transmitter, its contact, the filing institution, its contact office and the institution of the activity."""
    party = _party(writer, activity, TRANSMITTER)
    _write_name(writer, party, inst.transmitter_name)
    _write_address(writer, party, inst.transmitter_address)
    _write_phone(writer, party, inst.transmitter_phone)
    _write_number(writer, party, inst.transmitter_tin, TIN)
    _write_number(writer, party, inst.transmitter_control_code, CONTROL_CODE)

    _write_name(writer, _party(writer, activity, CONTACT), inst.transmitter_contact_name)

    party = _party(writer, activity, FILER)
    _put(party, "PrimaryRegulatorTypeCode", _code(inst.filing_institution_regulator, REGULATOR_CODES, "regulator"))
    _write_name(writer, party, inst.filing_institution_name)
    _write_address(writer, party, inst.filing_institution_address)
    _write_number(
        writer, party, inst.filing_institution_tin, _code(inst.filing_institution_tin_type, TAXPAYER_NUMBER_CODES, "TIN type")
    )
    _write_institution_type(
        writer, party, _code(inst.filing_institution_type, INSTITUTION_TYPE_CODES, "institution type"),
        inst.filing_institution_subtype, inst.filing_institution_type_description,
    )

    party = _party(writer, activity, OFFICE)
    _write_name(writer, party, inst.contact_office_name)
    _write_phone(writer, party, inst.contact_office_phone, inst.contact_office_phone_extension)

    place = _place(inst)
    party = _party(writer, activity, PLACE)
    _mark(party, "NoBranchActivityInvolvedIndicator", inst.no_branch_involved)
    _put(party, "PrimaryRegulatorTypeCode", _code(place.regulator, REGULATOR_CODES, "regulator"))
    _write_name(writer, party, inst.activity_institution_name)
    _write_address(writer, party, place.address)
    _write_number(writer, party, place.tin, _code(place.tin_type, TAXPAYER_NUMBER_CODES, "TIN type"))
    _write_number(writer, party, inst.activity_institution_rssd, RSSD)
    _write_institution_type(
        writer, party, _code(place.kind, INSTITUTION_TYPE_CODES, "institution type"), place.subtype, place.description
    )
    if inst.branch_address is not None:
        branch = _party(writer, writer.group(party, "PartyAssociation"), BRANCH)
        _write_address(writer, branch, inst.branch_address)
        _write_number(writer, branch, inst.branch_rssd, RSSD)


@dataclass(frozen=True)
class _Place:
    """The details of the institution where the activity took place."""

    tin: str | None
    tin_type: str
    address: FilingAddress | None
    regulator: str | None
    kind: str | None
    subtype: str | None
    description: str | None


def _place(inst: FilingInstitutionConfig) -> _Place:
    own = _Place(
        inst.activity_institution_tin, inst.activity_institution_tin_type, inst.activity_institution_address,
        inst.activity_institution_regulator, inst.activity_institution_type, inst.activity_institution_subtype,
        inst.activity_institution_type_description,
    )
    if not inst.activity_at_filing_institution:
        return own
    if any((own.tin, own.address, own.regulator, own.kind, own.subtype, own.description)):
        raise ValueError(
            "activity_at_filing_institution means that the filing institution's details count for both. "
            "Leave out the activity_institution fields other than the name and the RSSD number, or set it to false"
        )
    return _Place(
        inst.filing_institution_tin, inst.filing_institution_tin_type, inst.filing_institution_address,
        inst.filing_institution_regulator, inst.filing_institution_type, inst.filing_institution_subtype,
        inst.filing_institution_type_description,
    )


def _words(text: str) -> set[str]:
    plain = "".join(char for char in unicodedata.normalize("NFKD", text.casefold()) if not unicodedata.combining(char))
    return set(re.findall(r"[^\W_]+", plain))


def _write_subject(
    writer: _Writer,
    activity: ET.Element,
    entity: EntityRecord | None,
    details: SubjectDetails,
    wallets: Sequence[str],
    accounts_by_tin: Mapping[str, Sequence[str]],
) -> None:
    """One subject (Part I of the SAR). What nobody stated stays out, and `fincen_rules` then lists it as missing."""
    if details.last_name and entity is not None and not _words(details.last_name) & _words(entity.name):
        raise ValueError(f"The details for {entity.id} name somebody else than the records do; no SAR may name the wrong subject")
    unknown = frozenset(details.unknown)
    nobody_known = "everything" in unknown
    organization = (
        details.is_organization if details.is_organization is not None else entity is not None and entity.entity_type == "BUSINESS"
    ) and not nobody_known
    person = not organization and not nobody_known
    sex = (details.sex or "").upper()

    party = _party(writer, activity, SUBJECT)
    _mark(party, "AllCriticalSubjectInformationUnavailableIndicator", nobody_known)
    _mark(party, "BirthDateUnknownIndicator", person and "birth_date" in unknown)
    _mark(party, "FemaleGenderIndicator", sex == "FEMALE")
    _put(party, "IndividualBirthDateText", (details.birth_date or "").replace("-", ""))
    _mark(party, "MaleGenderIndicator", sex == "MALE")
    _mark(party, "NoKnownAccountInvolvedIndicator", details.no_account_involved)
    _mark(party, "PartyAsEntityOrganizationIndicator", organization)
    _mark(party, "UnknownGenderIndicator", person and "sex" in unknown)

    last_name = details.last_name or (entity.name if entity is not None and "last_name" not in unknown else None)
    if not nobody_known and (last_name or "last_name" in unknown):
        name = writer.group(party, "PartyName")
        _mark(name, "EntityLastNameUnknownIndicator", "last_name" in unknown)
        _mark(name, "FirstNameUnknownIndicator", person and "first_name" in unknown)
        _put(name, "PartyNameTypeCode", "L")
        _put(name, "RawEntityIndividualLastName", _name_text(last_name))
        _put(name, "RawIndividualFirstName", details.first_name)
        _put(name, "RawIndividualMiddleName", details.middle_name)
        _put(name, "RawIndividualNameSuffixText", details.suffix)
    _write_address(
        writer, party, details.address, frozenset(_ADDRESS_UNKNOWNS) if "address" in unknown else unknown & set(_ADDRESS_UNKNOWNS)
    )
    number_type = _code(details.taxpayer_number_type, TAXPAYER_NUMBER_CODES, "taxpayer_number_type")
    _write_number(writer, party, details.taxpayer_number, number_type or (EIN if organization else SSN))
    if "taxpayer_number" in unknown:
        _mark(writer.group(party, "PartyIdentification"), "TINUnknownIndicator", True)
    if details.document_number or details.document_type:
        paper = writer.group(party, "PartyIdentification")
        _put(paper, "OtherIssuerCountryText", (details.document_country or "").upper())
        _put(paper, "OtherIssuerStateText", (details.document_state or "").upper())
        _put(paper, "OtherPartyIdentificationTypeText", details.document_description)
        _put(paper, "PartyIdentificationNumberText", re.sub(r"[\s.-]", "", details.document_number or ""))
        _put(paper, "PartyIdentificationTypeCode", _code(details.document_type, DOCUMENT_CODES, "document_type"))
    if "document" in unknown:
        _mark(writer.group(party, "PartyIdentification"), "IdentificationPresentUnknownIndicator", True)
    for wallet in wallets:
        electronic = writer.group(party, "ElectronicAddress")
        _put(electronic, "ElectronicAddressText", wallet)
        _put(electronic, "ElectronicAddressTypeCode", "U")
    if accounts_by_tin:
        link = writer.group(party, "PartyAccountAssociation")
        _put(link, "PartyAccountAssociationTypeCode", "7")
        for tin, numbers in accounts_by_tin.items():
            bank = _party(writer, link, HOLDER)
            _write_number(writer, bank, tin, TIN)
            for number in numbers:
                account = writer.group(bank, "Account")
                _put(account, "AccountNumberText", number)
                _put(writer.group(account, "PartyAccountAssociation"), "PartyAccountAssociationTypeCode", "5")


def _sorted_accounts(
    account_ids: Sequence[str], ledger: CanonicalLedger, inst: FilingInstitutionConfig
) -> tuple[list[str], dict[str, list[str]]]:
    """The subject's wallets, and the accounts by the taxpayer number of the bank that holds them ("" when not known)."""
    wallets: list[str] = []
    accounts: dict[str, list[str]] = {}
    for raw_id in account_ids:
        clean = raw_id.strip()
        if is_digital_wallet_address(clean):
            if len(clean) > MAX_FINCEN_ELECTRONIC_ADDRESS_CHARS:
                raise ValueError(
                    f"Digital wallet address exceeds FinCEN ElectronicAddress limit ({MAX_FINCEN_ELECTRONIC_ADDRESS_CHARS} chars)"
                )
            wallets.append(clean)
            continue
        if len(clean) > MAX_FINCEN_ACCOUNT_NUMBER_CHARS:
            raise ValueError(
                f"Account identifier {clean!r} ({len(clean)} chars) exceeds FinCEN SAR XML 2.0 "
                f"40-char AccountNumberText limit; silent truncation is forbidden"
            )
        record = ledger.accounts.get(raw_id)
        other_bank = record.bank_id if record is not None else None
        # An account without a bank id is one of the bank's own. For another bank ARGUS never guesses the number.
        tin = _place(inst).tin if other_bank is None else inst.account_bank_tins.get(other_bank)
        accounts.setdefault(tin or "", []).append(clean)
    return wallets, accounts


def _boxes_to_check(typologies: Sequence[str]) -> list[tuple[str, str, str | None]]:
    """Type, subtype and description under items 32 to 42. FinCEN takes each subtype once."""
    boxes: dict[tuple[str, str], list[str]] = {}
    for typology in typologies or ["OTHER_SUSPICIOUS"]:
        box = TYPOLOGY_TO_FINCEN_CLASSIFICATION.get(typology.upper(), _OTHER_ACTIVITY)
        words = boxes.setdefault(box, [])
        if typology.upper() not in TYPOLOGY_TO_FINCEN_CLASSIFICATION:
            words.append(_one_line(typology.replace("_", " ")).lower())
    found = []
    for (kind, subtype), words in boxes.items():
        description = "; ".join(dict.fromkeys(filter(None, words)))
        if subtype.endswith("999") and not 0 < len(description) <= 50:
            description = "Described in the narrative"
        found.append((kind, subtype, description or None))
    return found


def compile_fincen_sar_xml(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    narrative_text: str,
    computed_totals_by_currency: dict[str, str],
    *,
    institution: FilingInstitutionConfig | None = None,
    fx_rates_to_usd: Mapping[str, str | Decimal] | None = None,
    co_subject_entity_ids: Sequence[str] | None = None,
) -> FinCENCompilationResult:
    """Compile a verified SAR_ESCALATION_DRAFT into a FinCEN SAR XML Schema 2.0 EFilingBatchXML draft.

    Fail-closed safeguards (H1-A / H1-B):
      1. Refuses non-SAR dispositions (`disposition != "SAR_ESCALATION_DRAFT"`).
      2. Refuses proposals with any unresolved MLRO `TypedHole`.
      3. Emits FinCEN `Party 33` (accused SAR Subject) ONLY for `proposal.subject_id`
         (or active verified owners when `proposal.subject_id` is an account ID) plus any
         explicitly corroborated `co_subject_entity_ids` — never sweeping innocent victims
         or counterparties from `proposal.cited_entity_ids` into `Party 33`.
    """
    if proposal.disposition != "SAR_ESCALATION_DRAFT":
        raise ValueError(
            f"Refusing to compile FinCEN SAR XML 2.0 for non-SAR disposition {proposal.disposition!r}; "
            "only 'SAR_ESCALATION_DRAFT' may produce a SAR"
        )
    open_holes = sorted(h.hole_id for h in proposal.typed_holes if not h.is_resolved)
    if open_holes:
        raise ValueError(
            f"Refusing to compile FinCEN SAR XML 2.0 while unresolved MLRO TypedHole(s) remain: {open_holes}"
        )
    inst = institution or FilingInstitutionConfig()
    ET.register_namespace("fc2", FINCEN_NS)
    ET.register_namespace("xsi", XSI_NS)

    exact_usd, fx_conversions, unconverted_currencies = compute_fincen_usd_total(
        computed_totals_by_currency,
        fx_rates_to_usd=fx_rates_to_usd,
    )
    rounded_usd = fincen_whole_dollar_ceiling(exact_usd)
    rounding_delta = rounded_usd - exact_usd

    eligible_txs = [
        ledger.transactions[eid]
        for eid in sorted(set(proposal.cited_event_ids))
        if ledger.eligibility(eid)[0]
    ]
    dts = sorted(parse_utc_timestamp(tx.event_at) for tx in eligible_txs)
    today_yyyymmdd = inst.filing_date_yyyymmdd or fincen_today().strftime("%Y%m%d")
    from_yyyymmdd = dts[0].strftime("%Y%m%d") if dts else today_yyyymmdd
    to_yyyymmdd = dts[-1].strftime("%Y%m%d") if dts else today_yyyymmdd
    narrative_chunks = chunk_narrative_for_fincen(narrative_text)

    # Resolve strict Subject Party 33 entities BEFORE emitting batch root so @PartyCount is exact.
    # Never promote mere counterparties/victims from `proposal.cited_entity_ids` into FinCEN Party 33.
    subject_id_set: set[str] = set()
    if proposal.subject_id in ledger.entities:
        subject_id_set.add(proposal.subject_id)
    elif proposal.subject_id in ledger.accounts:
        acct_rels = (
            ledger.active_relationships_in_window(dts[0], dts[-1], account_id=proposal.subject_id, inclusive_end=True)
            if dts
            else [rel for rel in ledger.relationships if rel.account_id == proposal.subject_id]
        )
        for rel in acct_rels:
            if rel.entity_id in ledger.entities:
                subject_id_set.add(rel.entity_id)

    if co_subject_entity_ids:
        cited_entity_set = set(proposal.cited_entity_ids)
        for raw_cid in co_subject_entity_ids:
            cid = str(raw_cid).strip()
            if not cid or cid not in ledger.entities:
                raise ValueError(
                    f"co_subject_entity_id {raw_cid!r} does not exist in pinned CanonicalLedger.entities"
                )
            if cid != proposal.subject_id and cid not in cited_entity_set:
                raise ValueError(
                    f"co_subject_entity_id {cid!r} must be cited in proposal.cited_entity_ids before Party 33 emission"
                )
            subject_id_set.add(cid)

    subject_entities = [ledger.entities[eid] for eid in sorted(subject_id_set) if eid in ledger.entities]

    root = ET.Element(
        _q("EFilingBatchXML"),
        {
            "TotalAmount": decimal_string(rounded_usd),
            "PartyCount": str(len(subject_entities) or 1),  # FinCEN counts the subjects, not all parties
            "ActivityCount": "1",
            "ActivityAttachmentCount": "0",
            "AttachmentCount": "0",
            f"{{{XSI_NS}}}schemaLocation": FINCEN_SCHEMA_LOCATION,
        },
    )
    _put(root, "FormTypeCode", "SARX")

    needs_prior_doc = inst.is_continuing_activity or inst.is_corrects_amends
    resolved_prior_doc: str | None = None
    if needs_prior_doc:
        if inst.prior_document_number is None:
            resolved_prior_doc = UNKNOWN_PRIOR_DOCUMENT_NUMBER
        else:
            cand_prior = inst.prior_document_number.strip()
            if not _PRIOR_DOC_NUM_RE.fullmatch(cand_prior):
                raise ValueError(
                    f"FinCEN SAR XML 2.0 EFilingPriorDocumentNumber must be 14 numeric digits, got {inst.prior_document_number!r}"
                )
            resolved_prior_doc = cand_prior
    elif inst.prior_document_number is not None:
        raise ValueError(
            "prior_document_number is only permitted on Continuing Activity or Corrected/Amended SAR filings"
        )

    cumulative_whole_usd: Decimal | None = None
    if inst.is_continuing_activity:
        if inst.prior_cumulative_usd is not None:
            raw_prior_cum = (
                decimal_string(inst.prior_cumulative_usd)
                if isinstance(inst.prior_cumulative_usd, Decimal)
                else str(inst.prior_cumulative_usd).strip()
            )
            try:
                prior_cum_dec = Decimal(raw_prior_cum)
            except Exception as exc:
                raise ValueError(f"Invalid prior_cumulative_usd value: {inst.prior_cumulative_usd!r}") from exc
            if not prior_cum_dec.is_finite() or prior_cum_dec < 0:
                raise ValueError(
                    f"prior_cumulative_usd must be a non-negative finite decimal, got {inst.prior_cumulative_usd!r}"
                )
            cumulative_whole_usd = fincen_whole_dollar_ceiling(prior_cum_dec) + rounded_usd
        elif rounded_usd > 0:
            cumulative_whole_usd = rounded_usd
        if cumulative_whole_usd is not None and cumulative_whole_usd > 0:
            cum_str_check = decimal_string(cumulative_whole_usd)
            if not _CUMULATIVE_WHOLE_USD_RE.fullmatch(cum_str_check):
                raise ValueError(
                    f"CumulativeTotalViolationAmountText ({cum_str_check!r}) exceeds FinCEN 15-digit whole-dollar limit"
                )
    elif inst.prior_cumulative_usd is not None:
        raise ValueError("prior_cumulative_usd is only valid when is_continuing_activity=True")

    writer = _Writer()
    activity = writer.group(root, "Activity")
    _put(activity, "EFilingPriorDocumentNumber", resolved_prior_doc)
    _put(activity, "FilingDateText", today_yyyymmdd)
    kind_of_report = writer.group(activity, "ActivityAssociation")
    _mark(kind_of_report, "ContinuingActivityReportIndicator", inst.is_continuing_activity)
    _mark(kind_of_report, "CorrectsAmendsPriorReportIndicator", inst.is_corrects_amends)
    _mark(kind_of_report, "InitialReportIndicator", not needs_prior_doc)
    _mark(kind_of_report, "JointReportIndicator", inst.is_joint_report)

    _write_institutions(writer, activity, inst)

    # Subject Party blocks (ActivityPartyTypeCode = 33), filtered to relationships active in [dts[0], dts[-1]]
    emitted_wallets: list[str] = []
    for entity in subject_entities:
        active_rels = (
            ledger.active_relationships_in_window(dts[0], dts[-1], entity_id=entity.id, inclusive_end=True)
            if dts
            else [rel for rel in ledger.relationships if rel.entity_id == entity.id]
        )
        owned_accounts = sorted({
            rel.account_id for rel in active_rels
            if not proposal.cited_account_ids or rel.account_id in proposal.cited_account_ids
        })
        wallets, accounts = _sorted_accounts(owned_accounts, ledger, inst)
        _write_subject(writer, activity, entity, inst.subjects.get(entity.id, SubjectDetails()), wallets, accounts)
        emitted_wallets.extend(wallet for wallet in wallets if wallet not in emitted_wallets)
    if not subject_entities:
        # The records know only an account number, not who owns it. A person has to say who it is, or that nobody knows.
        known = [proposal.subject_id] if proposal.subject_id in ledger.accounts else []
        emitted_wallets, accounts = _sorted_accounts(known, ledger, inst)
        details = inst.subjects.get(proposal.subject_id, SubjectDetails())
        _write_subject(writer, activity, None, details, emitted_wallets, accounts)

    suspicion = writer.group(activity, "SuspiciousActivity")
    _mark(suspicion, "AmountUnknownIndicator", rounded_usd <= 0)
    if inst.is_continuing_activity and cumulative_whole_usd is not None and cumulative_whole_usd > 0:
        _put(suspicion, "CumulativeTotalViolationAmountText", decimal_string(cumulative_whole_usd))
    _put(suspicion, "SuspiciousActivityFromDateText", from_yyyymmdd)
    _put(suspicion, "SuspiciousActivityToDateText", to_yyyymmdd)
    if rounded_usd > 0:
        _put(suspicion, "TotalSuspiciousAmountText", decimal_string(rounded_usd))
    class_meta: list[dict[str, str]] = []
    for type_id, subtype_id, description in _boxes_to_check(proposal.typologies):
        box = writer.group(suspicion, "SuspiciousActivityClassification")
        _put(box, "OtherSuspiciousActivityTypeText", description)
        _put(box, "SuspiciousActivitySubtypeID", subtype_id)
        _put(box, "SuspiciousActivityTypeID", type_id)
        class_meta.append({"type_id": type_id, "subtype_id": subtype_id, "meaning": description or ACTIVITY_SUBTYPES[subtype_id]})

    for ip_ind in inst.activity_ip_addresses:
        contact = writer.group(activity, "ActivityIPAddress")
        if ip_ind.timestamp_utc:
            ip_dt = parse_utc_timestamp(ip_ind.timestamp_utc)
            _put(contact, "ActivityIPAddressDateText", ip_dt.strftime("%Y%m%d"))
            _put(contact, "ActivityIPAddressTimeStampText", ip_dt.strftime("%H:%M:%S"))
        _put(contact, "IPAddressText", validate_fincen_ip_address(ip_ind.ip_address))

    own_notes: list[str] = []
    for cyb_ind in inst.cyber_event_indicators:
        code_clean = cyb_ind.event_type_code.strip()
        val_clean = _one_line(cyb_ind.event_value_text)
        if not code_clean or not val_clean:
            raise ValueError("FinCENCyberEventIndicator requires non-empty event_type_code and event_value_text")
        moment = parse_utc_timestamp(cyb_ind.event_timestamp_utc) if cyb_ind.event_timestamp_utc else None
        if moment is not None and code_clean not in ("1", "8"):
            own_notes.append(
                f"Item 44, cyber indicator of type {code_clean}: its time is left out, because FinCEN takes a time only with an IP address."
            )
            moment = None
        clue = writer.group(activity, "CyberEventIndicators")
        _put(clue, "CyberEventDateText", moment.strftime("%Y%m%d") if moment else None)
        _put(clue, "CyberEventIndicatorsTypeCode", code_clean)
        _put(clue, "CyberEventTimeStampText", moment.strftime("%H:%M:%S") if moment else None)
        _put(clue, "CyberEventTypeOtherText", cyb_ind.other_type_text)
        _put(clue, "EventValueText", val_clean)

    for block_idx, chunk in enumerate(narrative_chunks, 1):
        block = writer.group(activity, "ActivityNarrativeInformation")
        _put(block, "ActivityNarrativeSequenceNumber", str(block_idx))
        _put(block, "ActivityNarrativeText", chunk)

    ET.indent(root, space="  ")
    xml_bytes = f"{_XML_DECLARATION}\n".encode() + ET.tostring(root, encoding="utf-8") + b"\n"
    check = validate_fincen_sar_xml(xml_bytes)
    return FinCENCompilationResult(
        xml_bytes=xml_bytes,
        exact_usd_total=decimal_string(exact_usd),
        fincen_whole_dollar_usd=decimal_string(rounded_usd),
        rounding_delta_usd=decimal_string(rounding_delta),
        narrative_block_count=len(narrative_chunks),
        classifications=class_meta,
        fx_conversions=fx_conversions,
        unconverted_currencies=unconverted_currencies,
        digital_wallet_addresses=emitted_wallets,
        ip_indicator_count=len(inst.activity_ip_addresses),
        cyber_indicator_count=len(inst.cyber_event_indicators),
        prior_document_number=resolved_prior_doc,
        cumulative_whole_dollar_usd=(
            decimal_string(cumulative_whole_usd)
            if cumulative_whole_usd is not None and cumulative_whole_usd > 0
            else None
        ),
        filing_readiness=check.filing_readiness,
        placeholder_warnings=tuple(check.placeholder_warnings),
        notes=(*check.notes, *own_notes),
    )


def _header_errors(root: ET.Element, activities: Sequence[ET.Element]) -> list[str]:
    """FinCEN counts again what the first element says, and refuses the file when a number is wrong."""

    def total(name: str) -> int | None:
        text = (root.attrib.get(name) or "").strip()
        return int(text) if text.isdigit() and len(text) < 20 else None

    subjects = sum(kind_of(party) == SUBJECT for act in activities for party in act.findall(_q("Party")))
    amounts = [(act.findtext(f"{_q('SuspiciousActivity')}/{_q('TotalSuspiciousAmountText')}") or "").strip() for act in activities]
    files = sum(1 for act in activities if act.findtext(f"{_q('ActivitySupportDocument')}/{_q('OriginalAttachmentFileName')}"))
    expected = {
        "ActivityCount": (len(activities), "the number of SARs"),
        "PartyCount": (subjects, "the number of subjects"),
        "TotalAmount": (sum(int(text) for text in amounts if text.isdigit()), "the sum of the suspicious amounts"),
        "ActivityAttachmentCount": (files, "the number of SARs with an attachment"),
        "AttachmentCount": (files, "the number of attachments"),
    }
    return [
        f"EFilingBatchXML @{name} is {root.attrib.get(name)!r}, but {what} is {count}"
        for name, (count, what) in expected.items()
        if total(name) != count
    ]


def _association_errors(act: ET.Element, where: str) -> tuple[list[str], bool]:
    """The kind of report, the number of the prior report, and whether this is a continuing report."""
    errors: list[str] = []
    assoc_el = act.find(_q("ActivityAssociation"))
    if assoc_el is None:
        return [f"{where}: missing mandatory ActivityAssociation element"], False
    errors += [
        f"{where}: ActivityAssociation indicator {child.tag} must be 'Y' (omit inactive indicators), got {child.text!r}"
        for child in assoc_el
        if (child.text or "").strip() != "Y"
    ]
    is_continuing, is_corrects_amends, is_initial = (
        assoc_el.findtext(_q(name), default="").strip() == "Y"
        for name in ("ContinuingActivityReportIndicator", "CorrectsAmendsPriorReportIndicator", "InitialReportIndicator")
    )
    if not (is_initial or is_continuing or is_corrects_amends):
        errors.append(f"{where}: ActivityAssociation requires at least one of Initial/Continuing/CorrectsAmends='Y'")
    if is_initial and (is_continuing or is_corrects_amends):
        errors.append(
            f"{where}: InitialReportIndicator='Y' is mutually exclusive with Continuing/CorrectsAmends indicators"
        )
    prior_doc_el = act.find(_q("EFilingPriorDocumentNumber"))
    if prior_doc_el is not None:
        prior_doc_txt = (prior_doc_el.text or "").strip()
        if not _PRIOR_DOC_NUM_RE.fullmatch(prior_doc_txt):
            errors.append(f"{where}: EFilingPriorDocumentNumber must be 14 numeric digits, got {prior_doc_txt!r}")
        if is_initial and not (is_continuing or is_corrects_amends):
            errors.append(f"{where}: EFilingPriorDocumentNumber is forbidden on pure Initial SAR filings")
    elif is_continuing or is_corrects_amends:
        errors.append(
            f"{where}: Continuing or Corrected/Amended SAR requires EFilingPriorDocumentNumber (14-digit BSA ID)"
        )
    return errors, is_continuing


def _activity_errors(
    susp: ET.Element,
    where: str,
    *,
    is_continuing: bool,
    expected_exact_usd_total: Decimal | None,
    expected_cumulative_usd_total: Decimal | None,
) -> tuple[list[str], str | None]:
    """Dates and amounts of the suspicious activity, compared with the totals from the bank's records."""
    errors: list[str] = []
    from_d = susp.findtext(_q("SuspiciousActivityFromDateText"), default="").strip()
    to_d = susp.findtext(_q("SuspiciousActivityToDateText"), default="").strip()
    if len(from_d) != 8 or not from_d.isdigit() or len(to_d) != 8 or not to_d.isdigit():
        errors.append(f"{where}: SuspiciousActivity dates must be YYYYMMDD")
    elif from_d > to_d:
        errors.append(f"{where}: SuspiciousActivityFromDateText ({from_d}) > ToDateText ({to_d})")

    amt_unknown = susp.findtext(_q("AmountUnknownIndicator"))
    no_amt_inv = susp.findtext(_q("NoAmountInvolvedIndicator"))
    cum_txt_raw = susp.findtext(_q("CumulativeTotalViolationAmountText"))
    cum_txt = cum_txt_raw.strip() if cum_txt_raw is not None else None
    amt_txt = susp.findtext(_q("TotalSuspiciousAmountText"))
    if is_continuing:
        if cum_txt is None and amt_txt is not None:
            errors.append(f"{where}: ContinuingActivityReportIndicator='Y' requires CumulativeTotalViolationAmountText")
        elif cum_txt is not None and not _CUMULATIVE_WHOLE_USD_RE.fullmatch(cum_txt):
            errors.append(
                f"{where}: CumulativeTotalViolationAmountText must be 1-15 whole-dollar digits with no leading zeros, got {cum_txt!r}"
            )
        elif cum_txt is not None:
            cum_dec = Decimal(cum_txt)
            if amt_txt is not None and amt_txt.strip().isdigit():
                if cum_dec < Decimal(amt_txt.strip()):
                    errors.append(
                        f"{where}: CumulativeTotalViolationAmountText ({cum_txt}) cannot be less than TotalSuspiciousAmountText ({amt_txt.strip()})"
                    )
            if expected_cumulative_usd_total is not None:
                exp_cum_whole = decimal_string(fincen_whole_dollar_ceiling(expected_cumulative_usd_total))
                if cum_txt != exp_cum_whole:
                    errors.append(
                        f"{where}: CumulativeTotalViolationAmountText ({cum_txt}) does not match expected cumulative USD total ({exp_cum_whole})"
                    )
    elif cum_txt is not None:
        errors.append(
            f"{where}: CumulativeTotalViolationAmountText is forbidden when ContinuingActivityReportIndicator is not 'Y'"
        )
    if amt_txt is not None and (amt_unknown is not None or no_amt_inv is not None):
        errors.append(
            f"{where}: TotalSuspiciousAmountText is mutually exclusive with AmountUnknownIndicator/NoAmountInvolvedIndicator"
        )
    elif amt_txt is None and amt_unknown is None and no_amt_inv is None:
        errors.append(f"{where}: SuspiciousActivity requires TotalSuspiciousAmountText or AmountUnknownIndicator")

    if amt_txt is None:
        if expected_exact_usd_total is not None and fincen_whole_dollar_ceiling(expected_exact_usd_total) > 0:
            errors.append(
                f"{where}: missing TotalSuspiciousAmountText for positive expected USD total ({expected_exact_usd_total})"
            )
        return errors, None
    total_amount_text = amt_txt.strip()
    if not total_amount_text.isdigit():
        errors.append(
            f"{where}: TotalSuspiciousAmountText must be whole dollars only (no decimals), got {total_amount_text!r}"
        )
    elif expected_exact_usd_total is not None:
        expected_whole = decimal_string(fincen_whole_dollar_ceiling(expected_exact_usd_total))
        if total_amount_text != expected_whole:
            errors.append(
                f"{where}: TotalSuspiciousAmountText ({total_amount_text}) does not match "
                f"FinCEN ceiling of exact USD total ({expected_whole})"
            )
    return errors, total_amount_text


def _account_errors(act: ET.Element, where: str) -> list[str]:
    errors: list[str] = []
    for p_idx, party in enumerate(act.findall(_q("Party")), 1):
        for acct_idx, acct_node in enumerate(party.iter(_q("Account")), 1):
            acct_num_txt = acct_node.findtext(_q("AccountNumberText"), default="").strip()
            if not acct_num_txt:
                errors.append(f"{where} Party {p_idx} Account {acct_idx}: missing AccountNumberText")
            elif _TRUNCATED_EVM_WALLET_RE.fullmatch(acct_num_txt):
                errors.append(
                    f"{where} Party {p_idx} Account {acct_idx}: TRUNCATED_EVM_WALLET_ADDRESS ({acct_num_txt!r}); "
                    "42-char EVM/CVC wallets must be emitted losslessly in <ElectronicAddress>"
                )
    return errors


def _narrative_errors(act: ET.Element, where: str) -> tuple[list[str], int, int]:
    errors: list[str] = []
    blocks = act.findall(_q("ActivityNarrativeInformation"))
    chars = 0
    for idx, block in enumerate(blocks, 1):
        seq_num = block.findtext(_q("ActivityNarrativeSequenceNumber"), default="").strip()
        ntext = block.findtext(_q("ActivityNarrativeText"), default="")
        if seq_num != str(idx):
            errors.append(f"{where}: narrative block sequence mismatch (expected {idx}, got {seq_num!r})")
        if not ntext.strip():
            errors.append(f"{where}: narrative block {idx} is empty")
        chars += len(ntext)
    if chars > MAX_NARRATIVE_TOTAL_CHARS:
        errors.append(f"{where}: total narrative length {chars} > {MAX_NARRATIVE_TOTAL_CHARS}")
    return errors, len(blocks), chars


def _what_keeps_it_a_draft(root: ET.Element, xml_text: str) -> list[str]:
    """Everything that stands between this file and FinCEN, apart from errors."""
    found = still_missing(root, fincen_today())
    if NON_FILING_DRAFT_WATERMARK_PREFIX in xml_text:
        found.append(
            "XML carries ARGUS_NON_FILING_DRAFT_EXCEPTION non-filing watermark and is forbidden for BSA E-Filing submission"
        )
    if not xml_text.startswith(_XML_DECLARATION):
        found.append(f"The file does not start with {_XML_DECLARATION}. FinCEN refuses the file.")
    if "<fc2:EFilingBatchXML" not in xml_text:
        found.append("The names of the elements do not start with fc2. FinCEN refuses the file.")
    if not (root.attrib.get(f"{{{XSI_NS}}}schemaLocation") or "").startswith(f"{FINCEN_NS} "):
        found.append("The first element does not name FinCEN's schema (xsi:schemaLocation). FinCEN refuses the file.")
    return found


def validate_fincen_sar_xml(
    xml_bytes: bytes,
    *,
    expected_exact_usd_total: Decimal | None = None,
    expected_cumulative_usd_total: Decimal | None = None,
    expected_subject_names: Sequence[str] | None = None,
) -> FinCENXMLValidationResult:
    """Check a SAR filing against FinCEN's schema, FinCEN's written rules and, where given, the bank's own totals."""
    try:
        xml_text = decode_safe_xml_text(xml_bytes)
    except CanonicalError as exc:
        return FinCENXMLValidationResult(valid=False, errors=[str(exc)])

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return FinCENXMLValidationResult(valid=False, errors=[f"Malformed XML: {exc}"])

    errors = schema_errors(root)
    activities = root.findall(_q("Activity"))
    if root.tag != _q("EFilingBatchXML") or not activities:
        errors.append("EFilingBatchXML must contain at least one fc2:Activity")
        return FinCENXMLValidationResult(valid=False, errors=errors)
    errors += broken_rules(root) + _header_errors(root, activities)

    party_codes: list[str] = []
    total_amount_text: str | None = None
    total_blocks = 0
    total_chars = 0
    for a_idx, act in enumerate(activities, 1):
        where = f"Activity {a_idx}"
        party_codes += [kind_of(party) for party in act.findall(_q("Party"))]
        found, is_continuing = _association_errors(act, where)
        errors += found + _account_errors(act, where)
        susp = act.find(_q("SuspiciousActivity"))
        if susp is not None:
            found, amount = _activity_errors(
                susp,
                where,
                is_continuing=is_continuing,
                expected_exact_usd_total=expected_exact_usd_total,
                expected_cumulative_usd_total=expected_cumulative_usd_total,
            )
            errors += found
            total_amount_text = amount if amount is not None else total_amount_text
        for ip_idx, ip_node in enumerate(act.findall(_q("ActivityIPAddress")), 1):
            try:
                validate_fincen_ip_address(ip_node.findtext(_q("IPAddressText"), default="").strip())
            except ValueError as exc:
                errors.append(f"{where} ActivityIPAddress {ip_idx}: {exc}")
        for cyb_idx, cyb_node in enumerate(act.findall(_q("CyberEventIndicators")), 1):
            if not cyb_node.findtext(_q("EventValueText"), default="").strip():
                errors.append(f"{where} CyberEventIndicators {cyb_idx}: missing EventValueText")
        found, blocks, chars = _narrative_errors(act, where)
        errors += found
        total_blocks += blocks
        total_chars += chars

    if expected_subject_names is not None:
        allowed_subj_names = {str(n).strip() for n in expected_subject_names if str(n).strip()}
        emitted = [legal_name(party) for act in activities for party in act.findall(_q("Party")) if kind_of(party) == SUBJECT]
        unexpected_subjects = sorted(n for n in emitted if n and n not in allowed_subj_names)
        if unexpected_subjects:
            errors.append(
                f"Collateral/unexpected Party 33 SAR Subject(s) detected: {unexpected_subjects} "
                f"(allowed: {sorted(allowed_subj_names)})"
            )

    missing = _what_keeps_it_a_draft(root, xml_text)
    readiness: FinCENFilingReadiness = "EFILING_SUBMISSION_READY"
    if any("placeholder" in line or NON_FILING_DRAFT_WATERMARK_PREFIX in line for line in missing):
        readiness = "DRAFT_PLACEHOLDER_TIN"
    elif errors or missing:
        readiness = "DRAFT_INCOMPLETE"
    return FinCENXMLValidationResult(
        valid=len(errors) == 0,
        errors=errors,
        party_type_codes=party_codes,
        total_suspicious_amount=total_amount_text,
        narrative_blocks=total_blocks,
        narrative_total_chars=total_chars,
        filing_readiness=readiness,
        placeholder_warnings=missing,
        notes=side_notes(root),
    )
