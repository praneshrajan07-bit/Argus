"""Bank records in the terms a written report uses: deposits, wires, dates, who paid whom."""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from copy import copy
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from typing import Any

from .canonical import parse_utc_timestamp
from .ledger import CanonicalLedger, TransactionRecord
from .report_text import COUNTRY_CODES

HOME = "home"  # the account the report is about, and whoever holds it

_KINDS = {
    "wire": "wire", "wires": "wire", "wire transfer": "wire", "fedwire": "wire", "swift": "wire", "chips": "wire", "check": "check", "cheque": "check",
    "checks": "check", "ach": "ach", "direct deposit": "ach", "card": "card", "credit card": "card", "debit card": "card", "pos": "card", "atm": "atm_withdrawal",
    "bitcoin": "crypto", "btc": "crypto", "crypto": "crypto", "usdc": "crypto", "pyusd": "crypto", "stablecoin": "crypto", "money order": "money_order",
    "cashier's check": "money_order", "book transfer": "book", "internal transfer": "book", "transfer": "book", "zelle": "p2p", "venmo": "p2p", "cash app": "p2p", "p2p": "p2p",
    "paypal": "p2p", "fee": "fee", "interest": "interest", "merchant": "merchant", "loan": "loan", "cash out": "cash_out", "cash in": "cash_in",
    "cash or transfer": "unclear",
}
_NAMES_BEGIN_WITH = frozenset({"international", "domestic", "national", "direct", "express", "instant", "standard", "mobile", "online", "foreign"})
KIND_LABELS = {
    "cash_deposit": "cash deposit", "cash_withdrawal": "cash withdrawal", "atm_withdrawal": "ATM withdrawal", "wire": "wire", "check": "check", "ach": "ACH payment",
    "card": "card payment", "crypto": "crypto transfer", "money_order": "money order", "book": "transfer between accounts", "p2p": "person-to-person payment",
    "fee": "fee", "interest": "interest payment", "merchant": "card-sales deposit", "loan": "loan payment", "unknown": "transaction",
    "cash_out": "cash-out to a bank account", "cash_in": "transfer in from a bank account", "unclear": "cash-out",
}
# "Cash Out" in a payment app is a transfer to a bank account, so it is not here.
CASH_KINDS = frozenset({"cash_deposit", "cash_withdrawal", "atm_withdrawal"})

# Words a bank prints for the method itself. What is left of a description names a person, a firm or a branch.
METHOD_WORDS = frozenset(
    "cash deposit deposits dep withdrawal withdrawals withdrawl wd wire wires transfer transfers xfer trf ach debit debits credit credits card purchase purchases pos atm check "
    "checks chk ck cheque zelle venmo paypal payment payments pmt online mobile incoming outgoing inbound outbound domestic international intl foreign fed fedwire swift chips "
    "to from by via at for the in out sent received ref reference id no number visa mastercard recurring electronic external internal teller counter customer bank withdraw "
    "deposited type trn bnf org orig b o inv invoice memo desc description conf confirmation direct book person p2p fr pur tlr obi rfb ben benef beneficiary originator edi "
    "standard instant frm maker paid share draft drafts app payee sender receiver item purch crypto pmts out".split()
)
# Where the name ends and references begin: "BNF:ORVANTA IMPORT LTD OBI INV 2231", "WESTFIELD TLR07 REF 000482913"
# Where a name in a description ends: "REF 4490155", "TLR07". Whole words, or "Webb", "Idris" and "Tracey" would lose their names.
_STOP_RE = re.compile(r"(?:tlr|teller|ref|reference|trn|obi|rfb|trace|auth|ppd|ccd|web|id|inv|invoice|memo|conf|confirmation|term|terminal|seq|sequence|imad|omad|swf|txn)|\w*\d\w*")
_DESCRIPTOR_WORDS = frozenset("payroll salary rent loan mortgage fee fees charge monthly interest refund".split())
_TAIL_WORDS = _DESCRIPTOR_WORDS | {"merchant", "settlement"}
_GENERIC_WORDS = frozenset(
    "inc incorporated llc ltd limited corp corporation co company sa ag gmbh fze plc lp llp nv bv trading group holdings general services international national first united "
    "global american north south east west central city main street avenue road plaza mall center centre branch office the of and bank store market supplies consulting capital "
    "january february march april may june july august september october november december account customer business review report subject money cash".split()
)
_SAYS_NOTHING = frozenset("deposit deposits credit credits debit debits withdrawal withdrawals customer branch transaction misc miscellaneous counter regular teller in out |".split())
_COMPANY_WORDS = frozenset(
    "inc incorporated llc ltd limited corp corporation co company sa ag gmbh fze plc lp llp nv bv pte pty sarl srl spa trading group holdings services service supplies supply exchange logistics imports "
    "import exports export enterprises enterprise foods food partners capital consulting solutions industries industrial store stores market markets grocery bank trust fund foundation association "
    "fabrication roofing cabinetry marine maritime shipping freight cargo contractors contracting construction builders development properties property management realty electric electronics utilities "
    "utility cooperative insurance medical dental clinic hospital pharmacy drug university college school schools church city county state department agency restaurant cafe coffee bakery hotel motel "
    "motors auto automotive detailing repair sales wholesale retail outlet mart plaza studio salon nail textiles garments jewelers jewelry metals mining energy oil gas fuel farms agri agricultural "
    "commodities merchants merchant systems technologies technology tech digital software media communications telecom wireless airlines travel tours equipment rental machinery parts tools hardware "
    "furniture payroll staffing federal credit union savings financial securities investments ventures international global".split()
)
_SHORT_FORMS = {
    "br": "branch", "brch": "branch", "ofc": "office", "st": "street", "ave": "avenue", "av": "avenue", "blvd": "boulevard", "rd": "road", "intl": "international", "co": "company",
    "corp": "corporation", "ltd": "limited", "inc": "incorporated", "ctr": "center", "svc": "service", "svcs": "services", "hwy": "highway", "dr": "drive", "merch": "merchant",
    "setl": "settlement", "settl": "settlement", "mgmt": "management", "prop": "property", "pt": "point", "chg": "charge", "dept": "department", "sq": "square", "pk": "park", "mkt": "market",
    "soc": "social", "sec": "security", "inv": "invoice", "natl": "national", "assoc": "association", "assn": "association", "univ": "university", "hts": "heights", "ln": "lane", "pkwy": "parkway", "plz": "plaza", "bnk": "bank",
}
_COUNTRY_NAMES: dict[str, str] = {}
for _name, _code in COUNTRY_CODES.items():
    _COUNTRY_NAMES.setdefault(_code, _name.title().replace(" Of ", " of ").replace(" And ", " and "))


def name_words(text: str) -> tuple[str, ...]:
    """The words of a name or a bank description, with short forms written out."""
    return tuple(_SHORT_FORMS.get(w, w) for w in re.findall(r"[^\W_]+(?:['&][^\W_]+)*", text.lower().replace("'s ", " ")))


@dataclass(frozen=True)
class Name:
    """Somebody or something the records know by name."""

    key: str  # HOME, or "party:<id>", "account:<id>", "tx:<id>", "memo:<words>"
    label: str
    ref: str = ""  # the record's own identifier, where it has one
    place: bool = False  # a branch or a machine, rather than a person or a firm
    unclear: bool = False  # the words fit more than one name on file


@dataclass(frozen=True)
class Row:
    """One transaction."""

    record_id: str
    day: date
    minute: int | None
    amount: Decimal
    currency: str
    kind: str  # cash_deposit, wire, check, ... or "unknown"
    inflow: bool | None  # True: into the account the report is about
    source: frozenset[str]
    target: frozenset[str]
    memo: str
    row_number: int | None
    touches_home: bool = True
    is_transfer: bool = False  # the ledger itself calls it a transfer
    words: tuple[str, ...] = ()
    other: tuple[str, ...] = ()  # the other side, as far as the description names it
    place: tuple[str, ...] = ()  # the branch or machine
    balance: Decimal | None = None
    check_number: str | None = None
    banks: tuple[str, str] = ("", "")  # the bank that sent it and the bank that got it, where a wire log names them
    country: str = ""  # of the other side, where a statement has a column for it

    @property
    def says_little(self) -> bool:
        """True when the description leaves the method open, as a bare "DEPOSIT" does."""
        return self.kind == "unknown" and all(w in _SAYS_NOTHING or w in self.place or w.isdigit() for w in self.words)


def _kind_of(tx: TransactionRecord, inflow: bool | None) -> str:
    label = (tx.payment_format or "").strip().lower()
    if tx.event_type == "CASH_DEPOSIT" or (label == "cash" and inflow is True):
        return "cash_deposit"
    if tx.event_type == "CASH_WITHDRAWAL" or (label == "cash" and inflow is False):
        return "atm_withdrawal" if label == "atm" else "cash_withdrawal"
    return _KINDS.get(label, "unknown")


def _split_memo(memo: str, kind: str) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """All words of a description, then the other side it names, then the branch it names."""
    printed, _, type_words = re.sub(r"\S*\d{5,}\S*|#\s?\d+", " ", memo).partition(" | ")
    words = name_words(printed)
    every = (*words, "|", *name_words(type_words)) if type_words else words
    branch = next((i for i, w in enumerate(words) if w == "branch"), None)
    if branch is not None and (branch == 0 or words[branch - 1] in METHOD_WORDS):  # "CASH DEP BR#014 WESTFIELD TLR07"
        after = words[branch + 1 :]
        while after and (after[0] in METHOD_WORDS or after[0].isdigit()):  # "BR 07 SYCAMORE"
            after = after[1:]
        size = next((i for i, w in enumerate(after) if _STOP_RE.fullmatch(w)), len(after))
        if size:
            return every, (), after[:size]
    left, right = 0, len(words)
    while left < right and (words[left] in METHOD_WORDS or words[left].isdigit()):
        left += 1
    while right > left and (words[right - 1] in METHOD_WORDS or words[right - 1] in _DESCRIPTOR_WORDS or words[right - 1].isdigit()):
        right -= 1
    rest = words[left:right]
    rest = rest[: next((i for i, w in enumerate(rest) if i and _STOP_RE.fullmatch(w)), len(rest))]
    while rest and rest[-1] in _TAIL_WORDS:
        rest = rest[:-1]
    while rest and rest[0] in _DESCRIPTOR_WORDS:
        rest = rest[1:]
    if set(rest) <= {"service", "merchant", "services", "settlement"}:
        rest = ()
    if "branch" in rest or kind in CASH_KINDS:
        return every, (), rest[: rest.index("branch")] if "branch" in rest else rest
    return every, rest, ()


def _method_free(name: str) -> bool:
    """Whether a "counterparty" is one, and not "COUNTER" or "CASH"."""
    return any(w not in METHOD_WORDS and not w.isdigit() for w in name_words(name))


def country_name(code: str) -> str:
    name = _COUNTRY_NAMES.get(code, code)
    return f"the {name}" if name.endswith(("Islands", "States", "Kingdom", "Emirates")) or name in ("Bahamas", "Netherlands", "Philippines") else name


class Records:
    """A ledger, arranged so that a sentence can be compared with it."""

    def __init__(self, ledger: CanonicalLedger, *, subject_id: str | None = None, holder: str | None = None, account_number: str | None = None, only: frozenset[str] | None = None) -> None:
        """`only`: the transactions a draft cites, when it is read as speaking of those and no others."""
        self.chosen = only is not None
        printed_holder = ledger.reconciliation.get("statement_holder")
        holder = holder or (printed_holder if isinstance(printed_holder, str) else None)
        kept, table = ledger.reconciliation.get("statement_rows"), ledger.reconciliation.get("table_rows")
        notes: Mapping[str, Any] = kept if isinstance(kept, Mapping) else {}
        printed: Mapping[str, Any] = table if isinstance(table, Mapping) else {}  # types and notes beside named parties
        self.is_statement = bool(notes)
        self.branches = {key: re.sub(r"\s+", " ", str(note[4])).strip() for key, note in notes.items() if len(note) > 4 and note[4]}  # as the bank printed them, for a person to read
        heading = ledger.reconciliation.get("statement_heading")
        self.heading_words = frozenset(name_words(heading)) if isinstance(heading, str) else frozenset()
        self.home_accounts = frozenset({"STATEMENT-ACCOUNT"}) if self.is_statement and "STATEMENT-ACCOUNT" in ledger.accounts else self._find_home(ledger, subject_id, holder)
        self.home_is_a_guess = False
        if not self.home_accounts and subject_id is None:
            self.home_accounts, self.home_is_a_guess = self._busiest(ledger), True
        self.home_known = bool(self.home_accounts)
        self.rows: tuple[Row, ...] = ()
        self.display: dict[str, str] = {HOME: holder.strip() if holder and holder.strip() else "the account"}
        self.account_numbers: set[str] = set()
        self.party_types: dict[str, str] = {}
        self.party_countries: dict[str, set[str]] = {}
        self._ids: dict[str, Name] = {}
        self._refs: dict[tuple[str, ...], str] = {}
        self.ownerships = tuple((r.entity_id, r.account_id, parse_utc_timestamp(r.valid_from).date(), parse_utc_timestamp(r.valid_to).date() if r.valid_to else None) for r in ledger.relationships)
        self.recorded_countries = frozenset(e.country.strip().upper() for e in ledger.entities.values() if e.country and e.country.strip())
        self._numbered: dict[str, Name] = {}  # "Bank account ending 8092" -> found by its last digits
        self._starts: dict[str, list[tuple[tuple[str, ...], int, str]]] = {}  # first word -> (all words, position, key)
        self._memo_names: dict[tuple[str, ...], bool] = {}  # full name printed on a statement -> is it a branch
        home_owners = {rel.entity_id for rel in ledger.relationships if rel.account_id in self.home_accounts}
        if not self.is_statement:
            for entity in ledger.entities.values():
                key = HOME if entity.id in home_owners or entity.id == subject_id else f"party:{entity.id}"
                if key != HOME or HOME not in self.party_types:
                    self.display[key] = entity.name
                self.party_types[key] = entity.entity_type
                if entity.country:
                    self.party_countries.setdefault(key, set()).add(entity.country.strip().upper())
                self._ids[entity.id.lower()] = Name(key, entity.name, entity.id)
                self._refs[name_words(entity.name)] = entity.id
                if key != HOME and (digits := re.search(r"(\d{4,})\D*$", entity.name)):
                    self._numbered[digits.group(1)[-4:]] = Name(key, entity.name)
                self._index(name_words(entity.name), key)
            for account in ledger.accounts.values():
                key = HOME if account.id in self.home_accounts else f"account:{account.id}"
                self._ids.setdefault(account.id.lower(), Name(key, account.id, account.id))
                self.display.setdefault(key, account.id)
                if key == HOME:
                    self.account_numbers.add(account.id)
            for tx_id in ledger.transactions:
                self._ids.setdefault(tx_id.lower(), Name(f"tx:{tx_id}", tx_id))
        if holder and holder.strip():
            self._index(name_words(holder), HOME)
        stated = ledger.reconciliation.get("statement_account")
        for number in (account_number, stated if isinstance(stated, str) else None):
            if number and re.search(r"\d", number):
                self.account_numbers.add(re.sub(r"[^0-9A-Za-z*]", "", number))
        self.account_known = not self.is_statement or bool(self.account_numbers)
        zone = ledger.reconciliation.get("clock_zone")
        self.zone = zone if isinstance(zone, str) else "UTC"  # "" when the file prints times and no zone
        self.fees_apart = bool(ledger.reconciliation.get("fees_in_a_column"))  # fees that are not rows of their own
        self.account_words = frozenset(name_words(stated)) - {"account"} if isinstance(stated, str) else frozenset()  # "Business Checking ...7315"
        owners: dict[str, set[str]] = {}
        for rel in ledger.relationships:
            owners.setdefault(rel.account_id, set()).add(rel.entity_id)
        rows = [self._row(ledger, tx, owners, notes.get(tx.id), printed.get(tx.id)) for tx in ledger.transactions.values() if (only is None or tx.id in only) and ledger.eligibility(tx.id)[0]]
        self.rows = tuple(sorted(rows, key=lambda r: (r.day, r.minute or 0, r.row_number or 0, r.record_id)))
        if notes and len(self.rows) > 1:
            numbers = [r.row_number or 0 for r in rows]
            days = [r.day for r in sorted(rows, key=lambda r: r.row_number or 0)]
            if numbers and days[0] > days[-1]:  # newest first: later rows of one day come first in the file
                self.rows = tuple(sorted(rows, key=lambda r: (r.day, r.minute or 0, -(r.row_number or 0))))
        self._sum_up()
        for bank in {b for row in self.rows for b in row.banks if b}:
            self.display.setdefault(f"bank:{bank}", bank.title())
            self._index(tuple(bank.split()), f"bank:{bank}")
        for row in self.rows:
            for name, is_place in ((row.other, False), (row.place, True)):
                if name and name not in self._memo_names:
                    self._memo_names[name] = is_place
                    self._index(name, "memo")
                at = next((i for i in range(1, len(row.words)) if row.words[i : i + len(name)] == name), 0) if name and not is_place else 0
                if at and row.words[at - 1] in _NAMES_BEGIN_WITH and (longer := (row.words[at - 1], *name)) not in self._memo_names:
                    self._memo_names[longer] = False  # "OUTGOING WIRE INTERNATIONAL FINANCE BANK": how it was sent, or how the bank is called
                    self._starts.setdefault(longer[0], []).append((longer, 0, "memo"))  # found by its whole beginning only
        self.own = self._only_the_customers()  # set where the file holds other people's transactions too

    def _sum_up(self) -> None:
        """What follows from the rows: the days they cover, and the words that stand in them."""
        self.first = self.rows[0].day if self.rows else None
        self.last = self.rows[-1].day if self.rows else None
        self.printed_kinds = frozenset(r.kind for r in self.rows) - {"unknown"}  # methods this file puts a name to
        self.memo_words = frozenset(w for r in self.rows for w in r.words)
        self.judged: dict[Any, Any] = {}  # what `report_check` has found out about single sentences, so that an edit costs one sentence
        self._phrases = frozenset(
            tuple(singular(w) for w in r.words[i : i + size]) for r in self.rows for i in range(len(r.words)) for size in range(1, 7) if i + size <= len(r.words)
        )

    def _only_the_customers(self) -> Records | None:
        """The same records without the transactions of other people, where the file holds both. Otherwise None."""
        own = tuple(r for r in self.rows if r.touches_home)
        if not self.home_known or len(own) in (0, len(self.rows)):
            return None
        smaller = copy(self)
        smaller.rows, smaller.own = own, None
        smaller._sum_up()
        return smaller

    def _index(self, words: tuple[str, ...], key: str) -> None:
        for position, word in enumerate(words):
            self._starts.setdefault(word, []).append((words, position, key))
        if len(words) == 3 and key != "memo" and not self.is_company(" ".join(words)):  # "John Smith" and "John M. Smith" are John Michael Smith
            for shorter in ((words[0], words[2]), (words[0], words[1][0], words[2])):
                self._starts.setdefault(words[0], []).append((shorter, 0, key))

    @staticmethod
    def _busiest(ledger: CanonicalLedger) -> frozenset[str]:
        """The account most of the transactions touch, when one clearly leads. The report is then taken to be about it."""
        touched: dict[str, int] = {}
        for tx in ledger.transactions.values():
            for account_id in {a for a in (tx.source_account_id, tx.target_account_id) if a}:
                touched[account_id] = touched.get(account_id, 0) + 1
        ranked = sorted(touched.items(), key=lambda item: (-item[1], item[0]))
        clear = ranked and ranked[0][1] >= 0.6 * len(ledger.transactions) and (len(ranked) == 1 or ranked[0][1] > 1.5 * ranked[1][1])
        return frozenset({ranked[0][0]}) if clear else frozenset()

    @staticmethod
    def _find_home(ledger: CanonicalLedger, subject_id: str | None, holder: str | None) -> frozenset[str]:
        if holder and not subject_id:
            wanted = core_name(name_words(holder))
            named = {e.id for e in ledger.entities.values() if core_name(name_words(e.name)) == wanted}
            owned = {rel.account_id for rel in ledger.relationships if rel.entity_id in named}
            if owned:
                return frozenset(owned)
        if subject_id:
            owned = {rel.account_id for rel in ledger.relationships if rel.entity_id == subject_id}
            if subject_id in ledger.accounts:
                owned.add(subject_id)
            return frozenset(owned)
        touching = [{a for a in (tx.source_account_id, tx.target_account_id) if a} for tx in ledger.transactions.values()]
        common = set.intersection(*touching) if touching else set()
        return frozenset(common) if len(common) == 1 else frozenset()

    def _row(self, ledger: CanonicalLedger, tx: TransactionRecord, owners: Mapping[str, set[str]], note: Any, printed: Any = None) -> Row:
        when = parse_utc_timestamp(tx.event_at)
        out_of_home, into_home = tx.source_account_id in self.home_accounts, tx.target_account_id in self.home_accounts
        inflow = into_home if into_home != out_of_home else None
        if inflow is None and tx.event_type in ("CASH_DEPOSIT", "CASH_WITHDRAWAL"):
            inflow = tx.event_type == "CASH_DEPOSIT"

        def keys(account_id: str | None) -> frozenset[str]:
            if not account_id:
                return frozenset()
            found = {HOME} if account_id in self.home_accounts else {f"account:{account_id}"}
            known = (self._ids.get(owner.lower()) for owner in owners.get(account_id, ()))
            return frozenset(found | {n.key for n in known if n is not None})

        kind = _kind_of(tx, inflow)
        if isinstance(note, Sequence) and not isinstance(note, str) and len(note) >= 2:
            memo = re.sub(r"\s+", " ", str(note[1])).strip()
            words, other, place = _split_memo(memo, kind)
            memo = memo.replace(" | ", " ")
            if len(note) > 4 and note[4]:  # the branch has a column of its own
                place = tuple(w for w in name_words(str(note[4])) if w != "branch" and not w.isdigit())
                words = (*words, "|", *place, *(("branch",) if "branch" in name_words(str(note[4])) else ()))
            if len(note) > 9 and note[9] and _method_free(str(note[9])):  # the other side has a column of its own
                other = name_words(str(note[9]))
            balance = Decimal(str(note[2])) if len(note) > 2 and note[2] else None
            number = str(note[3]) if len(note) > 3 and note[3] else None
            if number is None and kind == "check" and (m := re.search(r"\b0*(\d{2,10})\b", memo)):
                number = m.group(1)
            clock = note[5] if len(note) > 5 and isinstance(note[5], int) else None
            return Row(tx.id, when.date(), clock, ledger.net_amount(tx.id), tx.currency, kind, inflow, keys(tx.source_account_id), keys(tx.target_account_id),
                       memo, int(note[0]), True, False, words, other, place, balance, number, country=str(note[8]) if len(note) > 8 and note[8] else "")
        provenance = ledger.provenance.get(("transactions", tx.id))
        row_number = provenance.row_number if provenance is not None and provenance.row_number > 0 else None
        minute = when.hour * 60 + when.minute
        if isinstance(printed, Sequence) and len(printed) > 5:  # a table that prints no time has none, not midnight
            minute = printed[5]
        return Row(tx.id, when.date(), minute, ledger.net_amount(tx.id), tx.currency, kind, inflow,
                   keys(tx.source_account_id), keys(tx.target_account_id), str(printed[1]) if printed else "", int(printed[0]) if printed else row_number,
                   not self.home_accounts or out_of_home or into_home, tx.event_type in ("TRANSFER", "FX_CONVERSION"), name_words(str(printed[1])) if printed else (),
                   banks=(_bank(printed[6]), _bank(printed[7])) if printed and len(printed) > 7 else ("", ""))

    # ── names ──

    def find_number(self, digits: str) -> Name | None:
        """Another account, named by its last digits: a party of a table, or "SAVINGS X4471" in a description."""
        last = re.sub(r"\D", "", digits)[-4:]
        if (known := self._numbered.get(last)) is not None or len(last) < 4:
            return known
        printed = {w for r in self.rows for w in r.words if re.fullmatch(rf"[x*.]*{last}", w)}
        word = next(iter(printed)) if len(printed) == 1 else ""
        return Name(f"memo:{word}", word) if word else None

    def find_id(self, word: str) -> Name | None:
        """An identifier as the ledger writes it: "ACCT-0042", "TX-3"."""
        return self._ids.get(word.lower())

    def find_name(self, words: Sequence[str], capital: Sequence[bool]) -> tuple[int, Name] | None:
        """The longest name on file that begins with `words[0]`: how many words it takes, and whose it is.

        Part of a name is enough when it can mean only one: "Fenwick", or "Jade Meridian" for Jade
        Meridian Ltd.
        """
        if not words or not capital[0]:
            return None
        best: dict[tuple[tuple[str, ...], str], int] = {}
        longest = 0
        for full, position, key in self._starts.get(words[0], ()):
            size = 0
            while size < len(words) and position + size < len(full) and words[size] == full[position + size]:
                size += 1
            while size and (words[size - 1] == "branch" or not capital[size - 1]):
                size -= 1
            if size and size >= longest:
                best = {k: v for k, v in best.items() if v == size}
                best[full, key] = size
                longest = size
        if not longest:
            return None
        plain = all(w in _GENERIC_WORDS or w in METHOD_WORDS or w.isdigit() for w in words[:longest])
        entire = any(len(full) == longest for full, _ in best) and (longest > 1 or words[1:2] == ["branch"])
        if (plain and not entire) or (longest == 1 and len(words[0]) < 4):
            return None  # "Main" alone says nothing; "Main Street" does when that is the whole name on file
        keys = {key if key != "memo" else "memo:" + " ".join(full) for full, key in best}
        phrase = " ".join(words[:longest])
        if any(key == "memo" for _, key in best):
            places = {self._memo_names[full] for full, key in best if key == "memo"}
            # The same words may stand for a branch and its machine, or for one firm printed in two ways.
            unclear = len({core_name(full) for full, key in best if key == "memo"}) > 1 or len({k for _, k in best}) > 1
            return longest, Name("memo:" + phrase, phrase.title(), "", places == {True}, unclear)
        key = next(iter(keys))
        ref = next((self._refs[full] for full, _ in best if full in self._refs), "")
        return longest, Name(key, self.display.get(key, phrase.title()), ref, False, len(keys) > 1)

    def owns_number(self, number: str, as_written: str) -> bool:
        """Whether an account number in the report is the one these records belong to."""
        whole, digits = re.sub(r"[^0-9A-Za-z*]", "", number), re.sub(r"\D", "", number)
        shortened = re.search(r"[Xx*]|ending", as_written) is not None
        for known in self.account_numbers:
            tail = re.sub(r"^.*[^0-9]", "", known)
            if whole == known or (len(digits) >= 4 and (shortened or tail != known) and (tail.endswith(digits) or digits.endswith(tail) and len(tail) >= 4)):
                return True
        return False

    def printed(self, words: Sequence[str]) -> bool:
        """Whether some description on file contains these words in a row, one or many."""
        return tuple(singular(w) for w in words) in self._phrases

    def mentions(self, row: Row, key: str) -> bool:
        """Whether a statement row prints this name."""
        wanted = tuple(singular(w) for w in key.removeprefix("memo:").split())
        size = len(wanted)
        return any(tuple(singular(w) for w in row.words[i : i + size]) == wanted for i in range(len(row.words) - size + 1))

    def party_of(self, row: Row, side: str = "") -> str | None:
        """One name for the other side of a row, so that different people can be counted."""
        if side in ("from", "to") and not row.other:
            named = sorted(k for k in (row.source if side == "from" else row.target) if k.startswith("party:") or k == HOME)
            return named[0] if len(named) == 1 else None
        if row.other:
            return " ".join(core_name(row.other))
        sides = sorted(k for k in row.source | row.target if k != HOME and k.startswith("party:"))
        return sides[0] if len(sides) == 1 and HOME in row.source | row.target else None

    @staticmethod
    def is_company(name: str) -> bool:
        return bool(set(name.split()) & _COMPANY_WORDS)

    # ── periods and places ──

    def covers(self, first: date, last: date) -> bool:
        return self.first is not None and self.last is not None and first <= self.last and last >= self.first

    def countries_of(self, keys: frozenset[str]) -> set[str]:
        return {c for k in keys for c in self.party_countries.get(k, ())}


def _bank(name: Any) -> str:
    return " ".join(name_words(str(name))) if name else ""


def singular(word: str) -> str:
    if len(word) > 4 and word.endswith(("ches", "shes", "sses", "xes")):
        return word[:-2]
    return word[:-1] if len(word) > 3 and word.endswith("s") and not word.endswith("ss") else word


def core_name(words: tuple[str, ...]) -> tuple[str, ...]:
    """A name without the words that only say what kind of firm it is."""
    kept = tuple(w for w in words if w not in ("incorporated", "llc", "limited", "corporation", "company", "sa", "fze", "plc", "gmbh", "ag", "lp", "llp") and not w.isdigit())
    return kept or words


# ── Plain words for what was found ───────────────────────────────────────────────────────────────


def say_day(value: date) -> str:
    return f"{value:%B} {value.day}, {value.year}"


def say_money(value: Decimal, currency: str = "USD") -> str:
    size = abs(value)
    figure = f"{size:,.2f}" if size == size.quantize(Decimal("0.01")) else f"{size:,f}"
    return ("-" if value < 0 else "") + (f"${figure}" if currency == "USD" else f"{currency} {figure}")


def say_count(count: int, label: str) -> str:
    special = {"money order or cashier's check": "money orders or cashier's checks", "transfer between accounts": "transfers between accounts", "cash": "cash transactions"}
    many = special.get(label) or (label + "es" if label.endswith(("ch", "sh", "x", "ss")) else label if label.endswith("s") else label + "s")
    return f"{'no' if count == 0 else count} {'cash transaction' if count == 1 and label == 'cash' else label if count == 1 else many}"


def say_rows(rows: Sequence[Row]) -> str:
    numbers = [r.row_number for r in rows if r.row_number is not None]
    if not numbers:
        return ""
    return f" (row{'s' if len(numbers) > 1 else ''} {', '.join(str(n) for n in numbers[:8])}{', ...' if len(numbers) > 8 else ''})"
