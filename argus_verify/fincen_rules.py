"""What FinCEN's filing guide asks for beyond the shape of the file.

Source: FinCEN SAR XML Schema User Guide, version 1.6 (August 2021). The schema says which fields there are and in what
order. The guide says who must fill in which field, and what FinCEN does when it is wrong or empty: refuse the file,
or take it and ask for a correction.

`broken_rules` finds what may never stand in a SAR. `still_missing` finds what a person has to add before the file can
go to FinCEN. Item numbers are those of the SAR form. FinCEN's own system has the last word: it can refuse a file for
reasons nobody outside can check.
"""
from __future__ import annotations

import datetime as dt
import re
import unicodedata
import xml.etree.ElementTree as ET
from collections.abc import Iterator

from .fincen_schema import FINCEN_NS, local_name
from .fincen_tables import ACTIVITY_SUBTYPES, ACTIVITY_TYPES, COUNTRIES, CYBER_INDICATORS, STATES

TRANSMITTER, CONTACT, FILER, OFFICE = "35", "37", "30", "8"
AGENCY, OFFICER, PLACE, BRANCH, SUBJECT, HOLDER = "18", "19", "34", "46", "33", "41"

# How often each kind of party stands in one SAR (guide, section 4.6).
PARTY_COUNTS = {
    TRANSMITTER: (1, 1), CONTACT: (1, 1), FILER: (1, 1), OFFICE: (1, 1), AGENCY: (0, 1), OFFICER: (0, 1),
    PLACE: (1, 99), SUBJECT: (1, 999),
}
PARTY_NAMES = {
    TRANSMITTER: "Transmitter", CONTACT: "Transmitter contact", FILER: "Filing institution",
    OFFICE: "Contact office", AGENCY: "Law enforcement agency", OFFICER: "Law enforcement contact",
    PLACE: "Institution where the activity took place", SUBJECT: "Subject", BRANCH: "Branch", HOLDER: "Account holder bank",
}

# Which party a field belongs to (guide, sections 4.6 and 5). FinCEN refuses the file when it stands elsewhere.
_FIELDS_OF: dict[str, tuple[str, ...]] = {
    **dict.fromkeys(
        (
            "AdmissionConfessionNoIndicator", "AdmissionConfessionYesIndicator",
            "AllCriticalSubjectInformationUnavailableIndicator", "BirthDateUnknownIndicator",
            "BothPurchaserSenderPayeeReceiveIndicator", "FemaleGenderIndicator", "IndividualBirthDateText",
            "MaleGenderIndicator", "NoKnownAccountInvolvedIndicator", "PartyAsEntityOrganizationIndicator",
            "PayeeReceiverIndicator", "PurchaserSenderIndicator", "UnknownGenderIndicator", "PartyOccupationBusiness",
            "ElectronicAddress", "PartyAccountAssociation", "FirstNameUnknownIndicator", "RawEntityIndividualLastName",
            "RawIndividualFirstName", "RawIndividualMiddleName", "RawIndividualNameSuffixText",
            "StateCodeUnknownIndicator", "PhoneNumberTypeCode", "IdentificationPresentUnknownIndicator",
            "OtherIssuerCountryText", "OtherIssuerStateText", "OtherPartyIdentificationTypeText",
        ),
        (SUBJECT,),
    ),
    **dict.fromkeys(
        (
            "EntityLastNameUnknownIndicator", "CityUnknownIndicator", "CountryCodeUnknownIndicator",
            "StreetAddressUnknownIndicator", "ZIPCodeUnknownIndicator", "TINUnknownIndicator", "PartyAssociation",
        ),
        (PLACE, SUBJECT),
    ),
    **dict.fromkeys(("LossToFinancialAmountText", "NoBranchActivityInvolvedIndicator"), (PLACE,)),
    **dict.fromkeys(("PayLocationIndicator", "SellingLocationIndicator", "SellingPayingLocationIndicator"), (PLACE, BRANCH)),
    **dict.fromkeys(("PrimaryRegulatorTypeCode", "OrganizationClassificationTypeSubtype"), (FILER, PLACE)),
    "ContactDateText": (OFFICER,),
    "NonUSFinancialInstitutionIndicator": (HOLDER,),
    "Address": (TRANSMITTER, FILER, PLACE, SUBJECT, BRANCH),
    "PhoneNumber": (TRANSMITTER, OFFICE, OFFICER, SUBJECT),
    "PhoneNumberExtensionText": (OFFICE, OFFICER, SUBJECT),
    "PartyIdentification": (TRANSMITTER, FILER, PLACE, SUBJECT, BRANCH, HOLDER),
    "Account": (HOLDER,),
}
TIN, TEST_CONTROL_CODE = "4", "TBSATEST"
CONTROL_CODE, SSN, EIN, FOREIGN_TIN, RSSD = "28", "1", "2", "9", "14"
DRIVERS_LICENSE, PASSPORT, ALIEN_CARD, OTHER_DOCUMENT = "5", "6", "7", "999"
TAXPAYER_NUMBERS = (EIN, SSN, FOREIGN_TIN)
DOCUMENTS = (DRIVERS_LICENSE, PASSPORT, ALIEN_CARD, OTHER_DOCUMENT)
_INSTITUTION_NUMBERS = (*TAXPAYER_NUMBERS, "10", "11", "12", "13", RSSD, "32", "33", "29")
_NUMBERS_OF = {
    TRANSMITTER: (TIN, CONTROL_CODE),
    FILER: _INSTITUTION_NUMBERS,
    PLACE: _INSTITUTION_NUMBERS,
    SUBJECT: (*TAXPAYER_NUMBERS, *DOCUMENTS),
    HOLDER: (TIN,),
    BRANCH: (RSSD,),
}
_KNOWN_AND_UNKNOWN = (
    ("RawStreetAddress1Text", "StreetAddressUnknownIndicator", "street"),
    ("RawCityText", "CityUnknownIndicator", "city"),
    ("RawStateCodeText", "StateCodeUnknownIndicator", "state"),
    ("RawZIPCode", "ZIPCodeUnknownIndicator", "ZIP code"),
    ("RawCountryCodeText", "CountryCodeUnknownIndicator", "country"),
    ("RawEntityIndividualLastName", "EntityLastNameUnknownIndicator", "last name"),
    ("RawPartyFullName", "EntityLastNameUnknownIndicator", "name"),
    ("RawIndividualFirstName", "FirstNameUnknownIndicator", "first name"),
    ("PartyIdentificationNumberText", "TINUnknownIndicator", "taxpayer number"),
    ("PartyIdentificationNumberText", "IdentificationPresentUnknownIndicator", "form of identification"),
    ("IndividualBirthDateText", "BirthDateUnknownIndicator", "date of birth"),
)
_ADDRESS_PARTS = _KNOWN_AND_UNKNOWN[:5]

_CANADA = frozenset({"AB", "BC", "MB", "NB", "NL", "NS", "NT", "NU", "ON", "PE", "QC", "SK", "YT"})
_MEXICO = frozenset(code for code in STATES if len(code) == 3)
_TERRITORIES = frozenset({"AS", "FM", "GU", "MH", "MP", "PR", "PW", "VI"})
_STATES_OF = {"US": STATES - _CANADA - _MEXICO, "CA": _CANADA, "MX": _MEXICO, **{code: frozenset({code}) for code in _TERRITORIES}}

_PRODUCTS = frozenset("2 3 4 5 6 7 8 9 10 11 12 13 14 16 17 18 19 20 30 46 47".split())
_INSTRUMENTS = frozenset("31 32 33 34 35 36 37 38 39 41".split())
_WITH_TIME = ("1", "8")  # item 44: only an IP address may carry a date and a time
_OTHER_CYBER = "999"
_CASINO, _SECURITIES, _OTHER_INSTITUTION = "1", "5", "999"
_PLACEHOLDER_NAMES = ("ARGUS DRAFT", "(UNFILED)")
_ROW_OF_DIGITS = "01234567890123456789"


def _q(name: str) -> str:
    return f"{{{FINCEN_NS}}}{name}"


def text_of(node: ET.Element | None, name: str) -> str:
    """The value of a field directly under a node, without the spaces around it."""
    return (node.findtext(_q(name)) or "").strip() if node is not None else ""


def _marked(node: ET.Element | None, name: str) -> bool:
    return text_of(node, name) == "Y"


def kind_of(party: ET.Element) -> str:
    return text_of(party, "ActivityPartyTypeCode")


def activity_type_of(subtype: str) -> str:
    """The item of the form (32 to 42) that a box under it belongs to: 114 belongs to 1, 9999 to 9, 12999 to 12."""
    return subtype[:-3] if subtype.endswith("999") else subtype[:-2]


def is_made_up_number(number: str) -> bool:
    """One digit nine times, or digits in a row such as 123456789: FinCEN takes neither for a taxpayer number."""
    clean = number.strip().replace("-", "")
    return bool(re.fullmatch(r"[0-9]+", clean)) and len(clean) >= 5 and (len(set(clean)) == 1 or clean in _ROW_OF_DIGITS)


def is_placeholder_name(name: str) -> bool:
    upper = name.strip().upper()
    return not upper or any(marker in upper for marker in _PLACEHOLDER_NAMES)


def legal_name(party: ET.Element) -> str:
    """The party's legal name as one text: first name, middle name, last name, suffix."""
    for name in party.findall(_q("PartyName")):
        if text_of(name, "PartyNameTypeCode") == "L":
            parts = ("RawIndividualFirstName", "RawIndividualMiddleName", "RawEntityIndividualLastName")
            own = " ".join(filter(None, (text_of(name, part) for part in (*parts, "RawIndividualNameSuffixText"))))
            return own or text_of(name, "RawPartyFullName")
    return ""


# What may never stand in a SAR


def _party_rules(party: ET.Element, label: str, kind: str) -> Iterator[str]:
    for node in _own_parts(party):
        field = local_name(node.tag) or node.tag
        if field in _FIELDS_OF and kind not in _FIELDS_OF[field] and (len(node) or (node.text or "").strip()):
            yield f"{label}: {field} does not belong to this party"
    names = party.findall(_q("PartyName"))
    legal = [name for name in names if text_of(name, "PartyNameTypeCode") == "L"]
    if len(legal) > 1 or (not legal and kind not in (SUBJECT, BRANCH, HOLDER)):
        yield f"{label}: must have exactly 1 legal PartyName ('L'), found {len(legal)}"
    if len(legal) < len(names) and kind not in (FILER, PLACE, SUBJECT):
        yield f"{label}: only a legal name may stand here, no other name"
    if kind == SUBJECT and any(text_of(name, "RawPartyFullName") for name in legal):
        yield f"{label}: a subject's legal name stands in RawEntityIndividualLastName, not in RawPartyFullName"
    for number in party.findall(_q("PartyIdentification")):
        code = text_of(number, "PartyIdentificationTypeCode")
        if code and code not in _NUMBERS_OF.get(kind, ()):
            yield f"{label}: an identification number of type {code} does not belong to this party"
        if text_of(number, "PartyIdentificationNumberText") and not code:
            yield f"{label}: an identification number has no type"
    for node in (party, *_own_parts(party)):
        for known, unknown, what in _KNOWN_AND_UNKNOWN:
            if text_of(node, known) and _marked(node, unknown):
                yield f"{label}: the {what} is given and also marked as unknown"
    for address in party.findall(_q("Address")):
        country, state, postal = (text_of(address, name) for name in ("RawCountryCodeText", "RawStateCodeText", "RawZIPCode"))
        if country and country not in COUNTRIES:
            yield f"{label}: {country!r} is not a country code"
        if state and state not in STATES:
            yield f"{label}: {state!r} is not a code of a state, territory or province"
        if postal and not re.fullmatch(r"[A-Za-z0-9]+", postal):
            yield f"{label}: the ZIP code holds something other than letters and digits"
    for box in party.findall(_q("OrganizationClassificationTypeSubtype")):
        kind_code, sub = text_of(box, "OrganizationTypeID"), text_of(box, "OrganizationSubtypeID")
        allowed = (_SECURITIES,) if kind == FILER else (_CASINO, _SECURITIES)
        if sub and (kind_code not in allowed or not sub.startswith(kind_code)):
            yield f"{label}: institution subtype {sub} does not fit institution type {kind_code}"
    for link in party.findall(_q("PartyAccountAssociation")):
        if text_of(link, "PartyAccountAssociationTypeCode") != "7":
            yield f"{label}: the link to the subject's accounts must have code 7"
        for bank in link.findall(_q("Party")):
            yield from _nested(bank, f"{label}, bank that holds the account", HOLDER)
            for account in bank.findall(_q("Account")):
                if text_of(account.find(_q("PartyAccountAssociation")), "PartyAccountAssociationTypeCode") != "5":
                    yield f"{label}: the link between an account and its bank must have code 5"
    for link in party.findall(_q("PartyAssociation")):
        for branch in link.findall(_q("Party")):
            yield from _nested(branch, f"{label}, branch", BRANCH)


def _nested(party: ET.Element, label: str, kind: str) -> Iterator[str]:
    if kind_of(party) != kind:
        yield f"{label}: the party must have code {kind}"
    yield from _party_rules(party, label, kind)


def _own_parts(party: ET.Element) -> Iterator[ET.Element]:
    """The party's own fields, not those of the parties and accounts inside it."""
    for child in party:
        yield child
        if local_name(child.tag) not in ("PartyAssociation", "PartyAccountAssociation", "Account"):
            yield from child


def _activity_rules(activity: ET.Element, prefix: str) -> Iterator[str]:
    counts = dict.fromkeys(PARTY_COUNTS, 0)
    for label, party in labelled_parties(activity, prefix):
        kind = kind_of(party)
        if kind not in counts:
            yield f"{prefix}a party of type {kind!r} cannot stand on its own in a SAR"
            continue
        counts[kind] += 1
        yield from _party_rules(party, label, kind)
    for kind, (least, most) in PARTY_COUNTS.items():
        if not least <= counts[kind] <= most:
            wanted = str(least) if least == most else f"{least} to {most}"
            yield f"{prefix}{counts[kind]} parties of type '{kind}' ({PARTY_NAMES[kind].lower()}), FinCEN wants {wanted}"
    filed = text_of(activity, "FilingDateText")
    date = real_date(filed)
    if re.fullmatch(r"[0-9]{8}", filed) and (date is None or date < dt.date(2000, 1, 1)):
        yield f"{prefix}the filing date {filed} is no real date after 1 January 2000"
    for box in activity.findall(f"{_q('SuspiciousActivity')}/{_q('SuspiciousActivityClassification')}"):
        kind, sub = text_of(box, "SuspiciousActivityTypeID"), text_of(box, "SuspiciousActivitySubtypeID")
        if kind in ACTIVITY_TYPES and sub in ACTIVITY_SUBTYPES and activity_type_of(sub) != kind:
            yield f"{prefix}activity code {sub} ({ACTIVITY_SUBTYPES[sub]}) does not belong to type {kind} ({ACTIVITY_TYPES[kind]})"
    for asset in activity.findall(_q("Assets")):
        group, sub = text_of(asset, "AssetTypeID"), text_of(asset, "AssetSubtypeID")
        if sub and sub not in {"5": _PRODUCTS, "6": _INSTRUMENTS}.get(group, frozenset()):
            yield f"{prefix}product or instrument code {sub} does not belong to type {group}"
    for clue in activity.findall(_q("CyberEventIndicators")):
        code = text_of(clue, "CyberEventIndicatorsTypeCode")
        if code not in _WITH_TIME and (text_of(clue, "CyberEventDateText") or text_of(clue, "CyberEventTimeStampText")):
            yield (
                f"{prefix}a cyber indicator of type {code} ({CYBER_INDICATORS.get(code, 'unknown')}) carries a date or a time; "
                "FinCEN takes them only with an IP address"
            )


def broken_rules(root: ET.Element) -> list[str]:
    """What stands in the file although FinCEN's guide says it never may. FinCEN refuses the whole file for each of these."""
    found: list[str] = []
    for node in root.iter():
        number = node.attrib.get("SeqNum", "1").strip()
        if not re.fullmatch(r"[0-9]{1,19}", number) or int(number) == 0:
            found.append(f"{local_name(node.tag) or node.tag}: @SeqNum={number!r} is not a positive number of at most 19 digits")
        value = node.text or ""
        if len(node) or not value:
            continue
        name = local_name(node.tag) or node.tag
        if any(unicodedata.category(char) in ("Cc", "Zl", "Zp") for char in value):
            found.append(f"{name}: the value holds a line break, a tab or another character that cannot be printed")
        elif value != value.strip(" "):
            found.append(f"{name}: the value starts or ends with a space")
    for prefix, activity in _activities(root):
        found.extend(_activity_rules(activity, prefix))
    return found


# What a person still has to add


def real_date(text: str) -> dt.date | None:
    try:
        return dt.datetime.strptime(text, "%Y%m%d").date() if re.fullmatch(r"[0-9]{8}", text) else None
    except ValueError:
        return None


_REFUSED = " FinCEN refuses the file without it."


def _address_gaps(party: ET.Element, label: str, *, may_be_unknown: bool) -> Iterator[str]:
    addresses = party.findall(_q("Address"))
    advice = " Give it, or say that it is unknown." if may_be_unknown else ""
    if not addresses:
        yield f"{label}: the address is missing.{advice}"
    for address in addresses:
        country = text_of(address, "RawCountryCodeText")
        state, postal = text_of(address, "RawStateCodeText"), text_of(address, "RawZIPCode")
        for known, unknown, what in _ADDRESS_PARTS:
            if what == "state" and country not in _STATES_OF:
                if state:
                    yield f"{label}: a state is given, but FinCEN has no states for {country or 'an unknown country'}."
                continue
            if not text_of(address, known) and not (may_be_unknown and _marked(address, unknown)):
                yield f"{label}: the {what} is missing.{advice}"
        if state and country in _STATES_OF and state in STATES and state not in _STATES_OF[country]:
            yield f"{label}: {state} is not a state, territory or province of {country}."
        if postal and (country == "US" or country in _TERRITORIES):
            if not re.fullmatch(r"[0-9]{5}(?:[0-9]{4})?", postal) or (len(postal) == 9 and postal.endswith(("0000", "9999"))):
                yield f"{label}: the ZIP code must have 5 or 9 digits, and 9 digits may not end in 0000 or 9999."


def _number_gap(number: str, code: str, label: str, shown: str) -> Iterator[str]:
    if code in (EIN, SSN) or (code == TIN and re.fullmatch(r"[0-9]{9}", number)):
        if not re.fullmatch(r"[0-9]{9}", number):
            yield f"{label}: the taxpayer number{shown} does not have 9 digits."
        elif is_made_up_number(number):
            yield f"{label}: the taxpayer number{shown} is a placeholder, not a real number."
    elif not re.fullmatch(r"[A-Za-z0-9*]+", number):
        yield f"{label}: the identification number{shown} holds something other than letters and digits."


def _taxpayer_gaps(party: ET.Element, label: str, codes: tuple[str, ...], *, refused: bool, may_be_unknown: bool) -> Iterator[str]:
    given = [
        (text_of(entry, "PartyIdentificationNumberText"), text_of(entry, "PartyIdentificationTypeCode"))
        for entry in party.findall(_q("PartyIdentification"))
        if text_of(entry, "PartyIdentificationTypeCode") in codes
    ]
    given = [(number, code) for number, code in given if number]
    if not given:
        if may_be_unknown and any(_marked(entry, "TINUnknownIndicator") for entry in party.findall(_q("PartyIdentification"))):
            return
        advice = " Give it, or say that it is unknown." if may_be_unknown else ""
        what = "the taxpayer number is missing" if kind_of(party) == SUBJECT else "missing a 9-digit TIN"
        yield f"{label}: {what}.{advice}{_REFUSED if refused else ''}"
    for number, code in given:
        # The number of an institution may be shown. The number of a customer never is.
        yield from _number_gap(number, code, label, "" if kind_of(party) == SUBJECT else f" {number}")


def _name_gaps(party: ET.Element, label: str, *, refused: bool, may_be_unknown: bool = False) -> Iterator[str]:
    name = legal_name(party)
    unknown = may_be_unknown and any(_marked(entry, "EntityLastNameUnknownIndicator") for entry in party.findall(_q("PartyName")))
    if not name and not unknown:
        yield f"{label}: the name is missing.{_REFUSED if refused else ''}"
    elif name and is_placeholder_name(name):
        yield f"{label}: the name {name!r} is a placeholder."


def _institution_gaps(party: ET.Element, label: str, kind: str) -> Iterator[str]:
    if not text_of(party, "PrimaryRegulatorTypeCode"):
        yield f"{label}: the primary federal regulator is missing.{_REFUSED}"
    boxes = party.findall(_q("OrganizationClassificationTypeSubtype"))
    if not boxes:
        yield f"{label}: the type of institution is missing.{_REFUSED}"
    for box in boxes:
        code, sub = text_of(box, "OrganizationTypeID"), text_of(box, "OrganizationSubtypeID")
        if not sub and (code == _SECURITIES or (code == _CASINO and kind == PLACE)):
            yield f"{label}: the subtype of institution is missing.{_REFUSED}"
        if (code == _OTHER_INSTITUTION) != bool(text_of(box, "OtherOrganizationTypeText")):
            yield f"{label}: a description belongs to institution type 999 (other), and only to that type."
        if sub.endswith("999") != bool(text_of(box, "OtherOrganizationSubTypeText")):
            yield f"{label}: a description belongs to institution subtype {sub or '(none)'} only when it means 'other'."


def _phone_gaps(party: ET.Element, label: str, *, ten_digits: bool) -> Iterator[str]:
    numbers = [text_of(entry, "PhoneNumberText") for entry in party.findall(_q("PhoneNumber"))]
    if not any(numbers):
        yield f"{label}: the telephone number is missing."
    for number in filter(None, numbers):
        if not re.fullmatch(r"[0-9]{10}" if ten_digits else r"[0-9]{1,16}", number) or len(set(number)) == 1:
            yield f"{label}: the telephone number must have {'10 digits' if ten_digits else 'at most 16 digits'} and nothing else."


def _document_gaps(party: ET.Element, label: str) -> Iterator[str]:
    entries = party.findall(_q("PartyIdentification"))
    papers = [entry for entry in entries if text_of(entry, "PartyIdentificationTypeCode") in DOCUMENTS]
    if not papers and not any(_marked(entry, "IdentificationPresentUnknownIndicator") for entry in entries):
        yield f"{label}, item 18: the form of identification is missing. Give it, or say that it is unknown."
    for paper in papers:
        code, country = text_of(paper, "PartyIdentificationTypeCode"), text_of(paper, "OtherIssuerCountryText")
        if code in (PASSPORT, ALIEN_CARD) and not country:
            yield f"{label}, item 18: the country that issued the document is missing."
        if code == DRIVERS_LICENSE and country in ("", *_STATES_OF) and not text_of(paper, "OtherIssuerStateText"):
            yield f"{label}, item 18: the state that issued the driver's license is missing."
        if (code == OTHER_DOCUMENT) != bool(text_of(paper, "OtherPartyIdentificationTypeText")):
            yield f"{label}, item 18: a description belongs to a document of type 'other', and only to that type."


def _subject_gaps(party: ET.Element, label: str) -> Iterator[str]:
    accounts = party.find(_q("PartyAccountAssociation")) is not None
    if accounts == _marked(party, "NoKnownAccountInvolvedIndicator"):
        yield f"{label}, item 27: give the subject's accounts, or say that no account is involved. One of the two, not both."
    if _marked(party, "AllCriticalSubjectInformationUnavailableIndicator"):
        return
    names = [name for name in party.findall(_q("PartyName")) if text_of(name, "PartyNameTypeCode") == "L"]
    yield from _name_gaps(party, f"{label}, item 4", refused=False, may_be_unknown=True)
    genders = sum(_marked(party, f"{word}GenderIndicator") for word in ("Female", "Male", "Unknown"))
    born = text_of(party, "IndividualBirthDateText")
    if _marked(party, "PartyAsEntityOrganizationIndicator"):
        if genders or born or _marked(party, "BirthDateUnknownIndicator"):
            yield f"{label}: an organization has no date of birth and no sex."
    else:
        if names and not any(text_of(name, "RawIndividualFirstName") or _marked(name, "FirstNameUnknownIndicator") for name in names):
            yield (
                f"{label}, item 5: the first name is missing. Give the last name and the first name separately, say that the "
                "first name is unknown, or say that the subject is an organization."
            )
        if genders != 1:
            yield f"{label}, item 8: give the subject's sex, or say that it is unknown."
        if not born and not _marked(party, "BirthDateUnknownIndicator"):
            yield f"{label}, item 19: the date of birth is missing. Give it, or say that it is unknown."
        elif born and born < "1900":
            yield f"{label}, item 19: the date of birth lies before 1900."
    yield from _address_gaps(party, f"{label}, items 11 to 15", may_be_unknown=True)
    yield from _taxpayer_gaps(party, f"{label}, item 16", TAXPAYER_NUMBERS, refused=False, may_be_unknown=True)
    yield from _document_gaps(party, label)


def _transmitter_gaps(party: ET.Element, label: str) -> Iterator[str]:
    yield from _name_gaps(party, label, refused=False)
    yield from _address_gaps(party, label, may_be_unknown=False)
    yield from _taxpayer_gaps(party, label, (TIN,), refused=False, may_be_unknown=False)
    yield from _phone_gaps(party, label, ten_digits=True)
    codes = [
        text_of(entry, "PartyIdentificationNumberText")
        for entry in party.findall(_q("PartyIdentification"))
        if text_of(entry, "PartyIdentificationTypeCode") == CONTROL_CODE
    ]
    if not codes:
        yield f"{label}: the transmitter control code is missing.{_REFUSED}"
    for code in codes:
        if code == TEST_CONTROL_CODE:
            yield f"{label}: {code} is the control code of FinCEN's test system. FinCEN refuses it in a real filing."
        elif not re.fullmatch(r"P[A-Z0-9]{7}", code):
            yield f"{label}: the control code {code!r} does not have 8 characters that start with P. FinCEN refuses the file."


def party_gaps(party: ET.Element, label: str) -> list[str]:
    """What one party still lacks before FinCEN would take the file without a complaint."""
    kind = kind_of(party)
    if kind == TRANSMITTER:
        return list(_transmitter_gaps(party, label))
    if kind == CONTACT:
        return list(_name_gaps(party, label, refused=False))
    if kind == OFFICE:
        return [
            *_name_gaps(party, f"{label}, item 93", refused=True),
            *_phone_gaps(party, f"{label}, item 94", ten_digits=False),
        ]
    if kind == FILER:
        return [
            *_name_gaps(party, f"{label}, item 76", refused=True),
            *_taxpayer_gaps(party, f"{label}, item 77", TAXPAYER_NUMBERS, refused=True, may_be_unknown=False),
            *_institution_gaps(party, f"{label}, items 75 and 79", kind),
            *_address_gaps(party, f"{label}, items 82 to 86", may_be_unknown=False),
        ]
    if kind == PLACE:
        found = [
            *_name_gaps(party, f"{label}, item 57", refused=True, may_be_unknown=True),
            *_taxpayer_gaps(party, f"{label}, item 59", TAXPAYER_NUMBERS, refused=True, may_be_unknown=True),
            *_institution_gaps(party, f"{label}, items 51 and 52", kind),
            *_address_gaps(party, f"{label}, items 61 to 65", may_be_unknown=True),
        ]
        branches = party.findall(f"{_q('PartyAssociation')}/{_q('Party')}")
        if bool(branches) == _marked(party, "NoBranchActivityInvolvedIndicator"):
            found.append(f"{label}, items 68 to 74: name the branch, or say that no branch was involved. One of the two, not both.")
        return found
    return list(_subject_gaps(party, label)) if kind == SUBJECT else []


def labelled_parties(activity: ET.Element, prefix: str = "") -> Iterator[tuple[str, ET.Element]]:
    """Each party of a SAR with the words a person would use for it."""
    parties = activity.findall(_q("Party"))
    kinds = [kind_of(party) for party in parties]
    for index, party in enumerate(parties):
        kind = kinds[index]
        name = PARTY_NAMES.get(kind, f"Party {index + 1}")
        yield prefix + (f"{name} {kinds[: index + 1].count(kind)}" if kinds.count(kind) > 1 else name), party


def _activities(root: ET.Element) -> Iterator[tuple[str, ET.Element]]:
    activities = root.findall(_q("Activity"))
    for index, activity in enumerate(activities, 1):
        yield (f"SAR {index}, " if len(activities) > 1 else ""), activity


def still_missing(root: ET.Element, today: dt.date) -> list[str]:
    """What a person has to add or put right before the file can go to FinCEN. `today` is the day in Washington."""
    found: list[str] = []
    for prefix, activity in _activities(root):
        for label, party in labelled_parties(activity, prefix):
            found.extend(party_gaps(party, label))
        filed = real_date(text_of(activity, "FilingDateText"))
        if filed is not None and filed > today:
            found.append(f"{prefix}the filing date {filed.isoformat()} lies in the future. FinCEN refuses the file.")
        for box in activity.findall(f"{_q('SuspiciousActivity')}/{_q('SuspiciousActivityClassification')}"):
            sub = text_of(box, "SuspiciousActivitySubtypeID")
            if sub.endswith("999") != bool(text_of(box, "OtherSuspiciousActivityTypeText")):
                found.append(f"{prefix}activity code {sub}: a description belongs to the code for 'other', and only to that code.")
        for clue in activity.findall(_q("CyberEventIndicators")):
            code = text_of(clue, "CyberEventIndicatorsTypeCode")
            if (code == _OTHER_CYBER) != bool(text_of(clue, "CyberEventTypeOtherText")):
                found.append(f"{prefix}cyber indicator {code}: a description belongs to type 999 (other), and only to that type.")
    return found


def side_notes(root: ET.Element) -> list[str]:
    """What FinCEN takes as it is, although a person may want to look at it."""
    found = []
    for prefix, activity in _activities(root):
        for label, party in labelled_parties(activity, prefix):
            for bank in party.findall(f"{_q('PartyAccountAssociation')}/{_q('Party')}"):
                if bank.find(_q("PartyIdentification")) is None:
                    found.append(
                        f"{label}, item 27: the taxpayer number of the bank that holds an account is left out. Give it if it is known."
                    )
            for entry in party.findall(_q("ElectronicAddress")):
                if text_of(entry, "ElectronicAddressTypeCode") == "U" and "." not in text_of(entry, "ElectronicAddressText"):
                    found.append(
                        f"{label}, item 22a: the form has no field for a wallet address, so it stands in the field for a website. "
                        "FinCEN takes the file and may answer with a minor warning. Name the wallet in the narrative too."
                    )
    return found
