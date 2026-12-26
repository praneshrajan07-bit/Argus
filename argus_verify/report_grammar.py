"""Read one sentence of a report as claims about transactions.

The grammar is the white list. A sentence is understood only when every word in it has a place here,
so a word nobody planned for can never hide behind a green mark: the sentence then goes to a person.

The reader separates the two halves of a claim, because they are checked differently. In "all of the
branch withdrawals took place at Maple Street" the first half says which transactions are meant and
the second says what is true of them. Mixing the two would make any such sentence true.

Nothing here looks at an amount or a date on file. `report_check` does the comparing.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace
from datetime import date, timedelta
from decimal import Decimal
from functools import wraps
from itertools import pairwise
from typing import Any, ParamSpec, TypeVar

from .report_records import CASH_KINDS, HOME, METHOD_WORDS, Name, Records, name_words, singular
from .report_text import COUNTRY_CODES, Fact

_DAY_MINUTES = 1_440


def _each(rows: Any) -> Sequence[Any]:
    """The rows of a small table of phrases. They differ in length, which a type checker would hold against them."""
    return tuple(rows)


# ── What a sentence is made of ───────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Token:
    kind: str  # Money, Day, Period, Time, Rate, Quantity, Name, Country, Account, checK number, w word, or the sign itself
    text: str
    start: int
    end: int
    fact: Fact | None = None
    name: Name | None = None
    capitals: bool = False  # written in capital letters, as a country code is


@dataclass(frozen=True)
class Value:
    """An amount as the report words it."""

    amount: Decimal
    currency: str
    start: int
    end: int
    near: bool = False
    bound: str = ""  # under, over, at_least, at_most
    whole: bool = True


@dataclass(frozen=True)
class Cond:
    """One condition on a transaction, and the words that set it."""

    kind: str
    value: Any
    start: int = -1
    end: int = -1


@dataclass(frozen=True)
class Measure:
    """Something said about a set of transactions as a whole: a total, an average, a number of branches."""

    role: str
    value: Any
    start: int
    end: int


@dataclass(frozen=True)
class Items:
    """A list: "$9,800 on June 3, $9,500 on June 4 and $9,900 on June 5"."""

    items: tuple[tuple[Cond, ...], ...]
    start: int
    end: int
    complete: bool = False


@dataclass(frozen=True)
class Rel:
    """Time counted from another event: "the day after a $9,900 cash deposit"."""

    low: int
    high: int
    unit: str  # day or minute
    anchor: Any = None  # a Claim or a Group; None means the clause before


@dataclass(frozen=True)
class Bits:
    """What a run of modifiers adds."""

    conds: tuple[Cond, ...] = ()
    measures: tuple[Measure, ...] = ()
    lists: tuple[Items, ...] = ()
    average: bool = False

    def __add__(self, other: Bits) -> Bits:
        return Bits(self.conds + other.conds, self.measures + other.measures, self.lists + other.lists, self.average or other.average)


@dataclass(frozen=True)
class Group:
    """A set of transactions as the report names it: "three of the five cash deposits"."""

    start: int
    end: int
    # bare, the, a, every, no, only, count, another; most, half, nearly, but ("all but one"); and for money spoken of
    # as a substance: mass ("cash"), whole ("the cash")
    quant: str = "bare"
    number: int | None = None
    bound: str = ""
    whole: int | None = None
    pick: str = ""  # largest, smallest, first, last
    conds: tuple[Cond, ...] = ()
    meanings: tuple[tuple[Cond, ...], ...] = ((),)
    bits: Bits = Bits()
    plural: bool = True
    label: str = "transaction"
    head: tuple[int, int] = (-1, -1)
    det: tuple[int, int] = (-1, -1)  # the words that say which and how many: "three of the five"
    mass: bool = False  # money spoken of as a substance: "the cash", "all funds"
    comma: int = -1  # where a comma sets the rest apart: "the last wire, sent on June 6"


@dataclass(frozen=True)
class Claim:
    """One thing the sentence says."""

    form: str  # rows, money, same, share, more, balance, located, overdrawn
    start: int
    end: int
    group: Group | None = None
    scope: Bits = Bits()
    value: Any = None
    other: Any = None
    frame: tuple[Cond, ...] = ()  # the opening words, such as "In January 2022,"
    actor: Name | None = None  # who sent or received, for "and, within the hour, sent $45,000 to ..."
    loose: bool = False  # read without the opening words that may cover it too: "In May, it received $900 and sent $700"

    def dated(self) -> bool:
        """Whether it says for itself when it happened."""
        said = [*self.scope.conds, *(c for x in self.scope.lists for item in x.items for c in item)]
        if self.group is not None:
            said += [*self.group.conds, *self.group.bits.conds, *(c for x in self.group.bits.lists for item in x.items for c in item)]
        return any(c.kind in ("day", "rel", "order", "edge_day") for c in said) or (isinstance(self.other, tuple) and any(isinstance(c, Claim) and c.dated() for c in self.other))


class TooLong(Exception):
    """The sentence has too many possible readings to try them all."""


# ── Words ────────────────────────────────────────────────────────────────────────────────────────

_ABOUT = ("approximately", "about", "around", "roughly", "approx", "an estimated", "close to", "~", "nearly", "almost")
_UNDER = ("just under", "just below", "slightly under", "slightly below", "slightly less than", "a little under", "immediately below", "just short of", "just shy of", "right under")
_UNDER_FAR = ("under", "below", "less than", "lower than", "short of", "beneath", "smaller than")
_OVER = ("just over", "just above", "slightly over", "slightly more than", "slightly above", "a little over", "a little more than")
_OVER_FAR = ("over", "above", "more than", "greater than", "in excess of", "higher than", "exceeding", "upwards of", "larger than", "bigger than")
_LIMIT = ("threshold", "limit", "mark", "level", "reporting threshold", "reporting limit", "ctr threshold", "reporting requirement", "currency transaction reporting threshold", "reporting level", "ctr limit", "filing threshold")
# Printed on so many lines that they pick nothing out.
_WEAK = METHOD_WORDS - {"zelle", "venmo", "paypal", "mobile", "recurring", "electronic", "teller", "online", "cashout", "instant", "standard"} | frozenset("| the of and".split())
_STRUCTURE = frozenset("balance balances account accounts total totals amount amounts date time number status currency day days month period export statement average overdrawn completed row rows record records opening closing".split())  # they speak of the file, not of a transaction
_JOINING = frozenset("the of and to from by at for in on with |".split())
_AT_LEAST = ("at least", "no less than", "not less than", "a minimum of")
_AT_MOST = ("at most", "no more than", "not more than", "up to", "a maximum of", "as much as")
_THE = ("the", "these", "those", "his", "her", "its", "their", "said", "such", "this", "that")
_LARGEST = ("largest", "biggest", "highest", "greatest")
_SMALLEST = ("smallest", "lowest")
_FIRST = ("first", "earliest", "opening", "initial")
_LAST = ("last", "latest", "final", "most recent", "closing")
_NTH = ("second", "third", "fourth", "fifth", "sixth", "seventh", "eighth")
_EMPTY_ADJECTIVES = ("verified", "observed", "cited", "net", "reviewed", "completed", "recorded", "listed", "separate", "individual", "different", "distinct", "posted", "eligible", "single", "total", "account", "bank", "transaction", "remaining")
_WHOLE_PERIOD = (
    *(f"{prep} {the} {word}period{rest}" for prep in ("during", "in", "over", "for", "within", "throughout", "across", "through") for the in ("the", "this", "that", "the entire", "the whole", "the same")
      for word in ("", "review ", "reporting ", "statement ", "relevant ", "time ", "covered ") for rest in ("", " under review", " reviewed", " in question", " covered")),
    "over the course of the period", "over the course of the review period", "during that time", "during this time", "during the time", "during this timeframe", "during the same time",
    "in the export", "in the statement", "on the statement", "in the records", "in the file", "on the account", "against the account", "in the account", "in the history", "in the account history",
    "during the review", "in the data", "on file", "in the bank's records", "in the ledger", "in this account", "on this account", "in the activity", "in the listing", "in the report period", "on record", "in the account activity", "in the wire log", "in the log",
    "of the period", "of the review period", "of the statement period", "in the course of the period", "over that period", "over this period", "over the time period", "over the timeframe", "throughout", "from start to finish", "during that period", "in that period", "in this period",
)
_MANNER = ("to the nearest cent", "to the nearest dollar", "rounded to the nearest cent", "rounded to the nearest dollar", "rounded", "between them", "by value", "by amount", "taken together", "alone", "of any kind", "at all", "as well", "in number", "exactly", "in total", "overall", "in all", "altogether", "together", "collectively", "respectively", "combined", "in aggregate", "in the aggregate", "in sum", "cumulatively", "overall ,", "in either direction", "of any type", "of any sort", "of any amount", "before fees", "excluding fees", "in total value", "in value", "in amount")
_TOTALING = (
    "totaling", "totalling", "for a total of", "for a combined total of", "for a combined", "for a grand total of", "amounting to", "adding up to", "summing to", "coming to", "worth",
    "for an aggregate of", "with a total of", "with a combined total of", "in the total amount of", "in the aggregate amount of", "for a total amount of", "a total of", "a combined",
    "which together came to", "which together totaled", "which totaled", "which came to", "which amounted to", "that totaled", "with a combined value of", "with a total value of",
    "for an aggregate total of", "aggregating", "a combined total of", "for a sum of", "which together amounted to", "which add up to", "that together totaled", "for a total value of",
)
_TOTALED = (
    "totaled", "totalled", "amounted to", "came to", "added up to", "add up to", "summed to", "aggregated", "equaled", "came to a total of", "had a combined value of",
    "total", "amount to", "were worth", "account for", "accounted for", "make up", "represent", "represented", "reached", "added up to a total of", "came to a combined", "sum to", "had a total value of", "came to a combined total of",
)
_IN_ALL = ("together", "in all", "in total", "altogether", "combined", "in aggregate", "in the aggregate", "total", "all told", "all together")
_AVERAGING = ("averaging", "with an average of", "for an average of", "an average of", "with an average amount of", "at an average of", "or an average of")
_PER_ONE = ("per withdrawal", "per deposit", "per wire", "per check", "per transaction", "per transfer", "per payment", "each", "apiece", "a piece", "per purchase")
_EACH = ("each", "apiece", "a piece", "per deposit", "per wire", "per check", "per withdrawal", "per transfer", "per payment")
_EACH_FOR = (
    "each for", "each of", "each at", "each in the amount of", "each being", "each", "all for", "all of", "all", "both for", "both", "all of them for", "all of them", "each one for",
    "each time in the amount of", "each time for", "both in the amount of", "all in the amount of", "each of them for", "each of them", "each of which was for", "each of which was", "this one for", "this one", "that one for",
    "both of which were for", "both of which were", "all of which were for", "all of which were", "every one for", "both of them for", "both of them", "each individually", "every dollar of it", "all of it", "every cent of it",
)
_FOR_AMOUNT = (
    "of", "for", "in the amount of", "in the amounts of", "in amounts of", "for the amount of", "for the amounts of", "in an amount of", "valued at", "at", "in the sum of", "with a value of",
    "in the exact amount of",
)
_SAME_AMOUNT = (
    "in the same amount", "for the same amount", "of the same amount", "in identical amounts", "for identical amounts", "of identical amounts", "in equal amounts", "of equal amounts",
    "in the exact same amount", "for the exact same amount", "all for the same amount", "all in the same amount", "of identical value", "all of the same amount", "of the same value",
    "for the same dollar amount",
)
_BRACKET = ("for amounts from", "in amounts from", "of amounts from")  # the ends of a range, or two round figures around it: only the first can be confirmed
_RANGING = ("for amounts ranging from", "ranging from", "ranging between", "ranging in amount from", "ranging in size from", "ranging in value from", "in amounts ranging from", "in amounts ranging between", "that ranged from", "which ranged from")
_RANGED = ("ranged from", "ranged between", "ranged in amount from", "ranged in size from", "ranged in value from", "ranged in amount between", "range from", "varied from", "varied between", "ran from", "ran between", "were between", "fell between", "spanned from")
_BETWEEN = ("between", "of between", "in amounts between", "for between", "for amounts between", "from", "in amounts of between", "in the range of", "in the range from", "valued between")
_CASH_MEDIUM = ("in cash", "in currency", "in u.s. currency", "in us currency", "as cash", "with cash")
_BY = ("by", "via", "through", "using", "by way of", "by means of", "through a")
_METHOD_NAMES: tuple[tuple[tuple[str, ...], frozenset[str]], ...] = (
    (("wire transfer", "wire transfers", "wire", "wires", "a wire transfer", "a wire"), frozenset({"wire"})),
    (("check", "checks", "cheque", "a check", "personal check"), frozenset({"check"})),
    (("ach", "ach transfer", "ach payment", "ach credit", "ach debit", "direct deposit"), frozenset({"ach"})),
    (("cash", "currency"), CASH_KINDS),
    (("card", "debit card", "credit card"), frozenset({"card"})),
    (("atm", "atms", "an atm"), frozenset({"atm_withdrawal"})),
    (("money order", "money orders", "cashier's check", "cashier's checks"), frozenset({"money_order"})),
    (("bitcoin", "crypto", "cryptocurrency"), frozenset({"crypto"})),
)
_AT_A_BRANCH = (
    "at the branches", "at the branch", "at a branch", "at branches", "at bank branches", "at a bank branch", "at the teller line", "at a teller line", "across the counter", "in person at a branch", "in branch", "in the branch", "in a branch", "at a teller window", "with a teller",
    "from a teller", "through a teller", "over the counter", "at the teller window", "at the counter", "at the teller",
)
_AT_AN_ATM = ("at an atm", "at atms", "from an atm", "from atms", "at the atm", "from the atm", "at the atms", "through an atm", "through atms", "via atm", "at an automated teller machine")
_TIMES: tuple[tuple[tuple[str, ...], int], ...] = ((("once",), 1), (("twice", "two times", "on two occasions"), 2))
_PLACE_NOUNS = ("branch", "branch office", "location", "office", "banking center", "atm", "branch location", "store", "site")
_PLACES = ("branches", "branch locations", "locations", "bank branches", "offices", "branch offices", "banking centers", "atms", "atm locations")
_PEOPLE = ("individuals", "people", "persons", "senders", "parties", "individual senders", "originators", "sources", "remitters")
_PERSON = ("recipient", "beneficiary", "person", "individual", "payee", "company", "sender", "party", "entity", "business", "counterparty", "source", "account", "remitter", "originator", "payer")
_FIRMS = ("companies", "businesses", "entities", "firms", "beneficiaries", "recipients", "counterparties", "payees", "accounts", "receivers", "customers")
_BRANCH_NOUNS = frozenset({"branch", "branch office", "banking center", "branch location", "office", "branches", "branch locations", "bank branches", "offices", "branch offices", "banking centers"})
_ATM_NOUNS = frozenset({"atm", "atms", "atm locations"})
_PERSON_NOUNS = frozenset({"individual", "individuals", "person", "persons", "people", "individual senders"})
_FIRM_NOUNS = frozenset({"company", "companies", "business", "businesses", "firm", "firms", "corporation", "corporations"})
_PIECES = ("events", "event ( s )", "event", "transactions", "transaction ( s )", "transaction", "installments", "parts", "batches", "entries", "movements", "operations")
_APART = ("eligible posted", "posted eligible", "eligible", "posted", "separate", "individual", "different", "distinct", "completed", "single", "separate posted")
_ORDINALS = {"the first": 1, "the second": 2, "the third": 3, "the fourth": 4, "the fifth": 5, "the sixth": 6, "the last": -1, "the final": -1, "first": 1, "second": 2, "third": 3}
_SOMEWHERE = (
    "a beneficiary", "beneficiaries", "a recipient", "recipients", "an account", "accounts", "a company", "companies", "an individual", "individuals", "a party", "parties", "a payee", "payees",
    "an entity", "entities", "a business", "businesses", "a counterparty", "counterparties", "senders", "a sender", "banks", "a bank",
)
_IN_COUNTRY = ("in", "located in", "based in", "held in", "within", "that is located in", "registered in", "inside")
_OUTSIDE = ("outside", "outside of", "located outside", "located outside of", "based outside", "based outside of")
_HOME = (
    "the customer", "the account", "the subject", "the client", "the account holder", "the accountholder", "the account owner", "this account", "this customer", "our customer", "the member",
    "the customer's account", "the subject's account", "the account holder's account", "the client's account", "the business", "the company", "his account", "her account", "their account",
    "its account", "the business's account", "the company's account", "the subject account", "the reviewed account", "that account", "the member's account", "customer", "the account under review",
    "our member", "this member", "this subject", "the cardholder", "the account owner's account", "the accountholder's account", "this business", "the subject business", "the customer's bank account",
    "the business account", "the checking account", "the subject company", "the customer account", "the account itself", "the entity's account", "the deposit account", "the business checking account", "the corporate account", "the operating account", "the user", "the user's account", "the app user", "the subject's app account",
)
_WHICH_DAYS = ("from", "between", "beginning", "starting", "ending", "ended", "of", "before", "after", "prior", "following", "leading", "since", "covered", "covering", "through", "until", "up to")
_SOMEONE = ("he", "she", "they", "it", "him", "them")
_OBSERVERS = (
    "review", "analysis", "examination", "export", "records", "statement", "statements", "account", "account history", "transaction history", "activity", "account activity", "file", "bank records",
    "account records", "ledger", "transaction records", "account statement", "account statements", "bank statement", "bank statements", "profile", "history", "investigation", "account review", "data",
    "transaction activity", "export file", "bank's records", "transaction data",
)
_OBSERVED = (
    "shows", "showed", "show", "reflects", "reflected", "reflect", "indicates", "indicated", "indicate", "reveals", "revealed", "reveal", "disclosed", "discloses", "identified", "identifies", "lists",
    "listed", "list", "contains", "contained", "contain", "found", "noted", "confirms", "confirmed", "confirm", "records", "recorded", "documented", "documents", "detected",
)
_ALSO_NOTED = (
    "for example ,", "for instance ,", "also noted was", "also noted were", "also observed was", "also observed were", "noted was", "noted were", "it was noted that", "it was observed that", "also of note was", "of note ,", "of note is",
    "of note was", "of note were", "we observed", "we identified", "we noted", "we also observed", "we also noted", "the bank identified", "the bank observed", "in addition ,", "additionally ,", "notably ,",
    "specifically ,", "in particular ,", "in detail ,", "as noted ,", "the reviewer noted", "the analyst noted", "the analyst identified", "furthermore ,", "moreover ,", "by comparison ,", "in contrast ,",
    "also identified were", "also identified was", "also seen was", "also seen were", "meanwhile ,", "separately ,", "of these ,", "to summarize ,", "in summary ,", "during this time ,",
)
_EXCLUDING = ("excluding", "apart from", "aside from", "other than", "except for", "not counting", "setting aside", "leaving aside")
_GREATER = ("greater than", "larger than", "higher than", "more than", "bigger than", "far greater than", "far larger than", "well above", "far more than", "much larger than", "much greater than")
_SMALLER = ("less than", "smaller than", "lower than", "far less than", "much smaller than", "far smaller than", "well below")
_SHOWS = (
    "the export shows", "the records show", "the statement shows", "the account statement shows", "records show", "the review shows", "the account shows", "the account activity shows",
    "the statement reflects", "the account reflects", "the records reflect", "the export reflects", "bank records show", "account records show", "the transaction history shows",
    "the file shows", "the review identified", "a review of the account shows", "the review showed", "the account history shows", "the statement lists", "the export lists", "the account showed",
    "transaction records show", "our records show", "the bank's records show", "the review found", "the account statement reflects", "a review of the account identified", "statement shows",
)
_ONLY = ("only", "just")
_TOGETHER = ("together", "combined", ", together ,", "jointly", "collectively", ", combined ,", "taken together", ", taken together ,", "between them", "in combination")
_THEN = ("then", "subsequently", "later", "thereafter", "afterwards", "afterward", "after that", "next", "in turn")  # it came after what was said before
_ALSO = ("also", "again", "successfully", "additionally", "likewise")  # no claim of their own
_MOST = ("most of", "most", "the majority of", "a majority of", "more than half of", "over half of", "the bulk of", "well over half of", "the greater part of")
_HALF = ("half of", "exactly half of", "one half of", "one-half of")
_NEARLY = ("nearly all of", "nearly all", "almost all of", "almost all", "virtually all of", "virtually all", "nearly every one of", "almost every one of", "nearly every", "almost every", "the vast majority of")
_OUTBOUND = tuple(f"on the {side} side" for side in ("outbound", "outgoing", "outflow", "debit", "withdrawal", "disbursement", "sending"))
_INBOUND = tuple(f"on the {side} side" for side in ("inbound", "incoming", "inflow", "credit", "deposit", "receiving"))
_THERE = ("there were", "there was", "there are", "there is", "there have been", "there had been", "there has been")
_BE = ("was", "were", "is", "are", "had been", "have been", "has been", "being")
_NOT = ("not",)
_PASSING = (*_THEN, *_ALSO, "each", "all", "both")  # may stand between "were" and the verb
_JOIN = (", when", ", and", "and ,", ", before", "before", ", after", ", which", ", while", ", but", ", then", ", and then", "; and", ";", "and", "while", "but", ",", ":", "and then", ", with", "then", ". and", ", plus")
_JOIN_ORDER = {  # what a joining word says about time; the others say nothing
    ", then": "after", ", and then": "after", "and then": "after", "then": "after", ", after": "before", ", when": "same day", ", before": "after", "before": "after",
}
_EQUALED = ("equaled", "were equivalent to", "was equivalent to", "came to", "was", "were", "amounted to", "were equal to", "was equal to", "corresponded to", "worked out to")  # two sums side by side
_MADE_UP = (*_EQUALED, "made up", "accounted for", "represented", "constituted", "comprised", "made up about", "make up", "account for")  # a part and its whole
_ALL_MONEY = (
    "everything credited to the account", "the money credited to the account", "the funds credited to the account", "all credits", "the total credits", "all money credited to the account",
    "all funds credited to the account", "total credits", "the money deposited", "all deposits", "the money received", "all incoming funds", "the funds received", "the money coming in",
    "all money coming into the account", "total deposits",
)
_FRACTIONS: tuple[tuple[tuple[str, ...], Decimal], ...] = (
    (("half", "one half", "one-half"), Decimal(50)), (("a third", "one third", "one-third"), Decimal(100) / 3), (("two thirds", "two-thirds"), Decimal(200) / 3),
    (("a quarter", "one quarter", "one-quarter", "a fourth"), Decimal(25)), (("three quarters", "three-quarters", "three fourths", "three-fourths"), Decimal(75)),
    (("a fifth", "one fifth", "one-fifth"), Decimal(20)),
)

_TO_A_BANK = tuple(f"to {whose} {bank}" for whose in ("the", "a", "his", "her", "their", "its", "an external", "a linked", "the linked", "an outside", "his linked", "her linked", "their linked", "the external") for bank in ("bank", "bank account")) + (
    "to bank accounts", "to linked bank accounts", "to external bank accounts", "to an external account", "to external accounts", "to a linked account", "to linked accounts")
_IN_THE_APP = tuple(f"{how} the {what}" for how in ("through", "on", "via", "in", "using", "within") for what in ("payment app", "app", "platform", "payment platform", "mobile payment app", "peer-to-peer payment app", "peer-to-peer platform", "money transfer app"))
_LAST_DAY = tuple(f"the {word} day {rest}" for word in ("last", "final", "closing") for rest in ("of activity", "of the period", "of the review period", "in the export", "of the export", "on record", "of the statement period", "of account activity", "with any activity"))
_FIRST_DAY = tuple(f"the {word} day {rest}" for word in ("first", "opening") for rest in ("of activity", "of the period", "of the review period", "in the export", "of the export", "on record", "of the statement period", "of account activity", "with any activity"))
_WITH_THE_NOTE = (
    "marked", "with the note", "with the memo", "with the notation", "labeled", "described as", "with the reference", "each with the note", "both with the note", "all with the note", "noted", "each noted", "both noted", "all noted", "with the remittance text", "with the remittance information",
    "with the text", "with the memo line", "with a memo of", "with a note of", "with the description", "bearing the note", "bearing the memo", "carrying the note", "carrying the memo", "annotated", "each annotated", "referencing", "each referencing", "with a reference to", "with the message",
    "bearing the reference", "each marked", "both marked", "under reference", "with reference", "with the reference number", "under the reference", "each with the memo", "both with the memo", "all with the memo", "with the comment", "captioned", "each labeled", "both labeled", "described in the memo as",
)
_CARRIED_THE_NOTE = tuple(f"{verb} the {adjective}{noun}" for verb in ("carried", "had", "bore", "carry", "included", "contained", "showed", "listed", "cited", "all carried", "each carried", "both carried") for adjective in ("", "same ") for noun in (
    "payment reference", "wire reference", "reference line", "memo text", "memo", "note", "notation", "remittance text", "remittance information", "memo line", "reference", "description", "text", "message", "remittance note", "payment note", "comment")) + ("was labeled", "were labeled", "was marked", "were marked", "was noted", "were noted", "was annotated", "were annotated",
    "was described as", "were described as", "referenced", "read", "reads", "all read", "each read", "both read")

# surface form -> (what it does to the money, method it implies)
#   light: happened, says nothing more     out / in: seen from whoever acts     deposit / withdraw: on the account itself
_PARTICIPLES: dict[str, tuple[str, str | None]] = {
    **{w: ("light", None) for w in (
        "made", "conducted", "completed", "processed", "posted", "executed", "recorded", "noted", "observed", "identified", "listed", "performed", "initiated", "carried out", "entered",
        "originated", "reviewed", "written", "assessed", "reflected", "placed", "spaced", "distributed", "split", "divided", "presented", "captured", "registered", "transmitted",
        "shown", "seen", "found", "transacted", "booked", "cleared", "logged", "reported", "detected", "effected", "undertaken", "negotiated", "imposed", "applied")},
    **{w: ("out", None) for w in ("moved", "moved on", "sent", "sent out", "sent on", "transferred", "transferred out", "remitted", "paid", "paid out", "disbursed", "moved out", "issued", "forwarded", "directed", "routed", "addressed")},
    **{w: ("out", "wire") for w in ("wired", "wired out", "wired on", "wire transferred")},
    **{w: ("withdraw", None) for w in ("withdrawn", "taken out", "debited", "drawn", "charged", "taken", "debited from the account", "pulled out", "pulled", "going out", "leaving the account", "going out of the account", "drawn on the account", "written on the account", "written from the account", "cashed",
        "spent", "moved out of the account", "sent out of the account", "purchased", "removed", "removed from the account", "taken out of the account", "withdrawn from the account", "paid from the account", "paid out of the account", "transferred out of the account", "debited to the account")},
    **{w: ("withdraw", "cash_out") for w in ("cashed out",)},
    **{w: ("in", None) for w in ("received", "collected", "taken in", "accepted")},
    **{w: ("light", None) for w in ("sent or received", "received or sent", "sent and received", "received and sent", "deposited or withdrawn", "made or received")},
    **{w: ("deposit", None) for w in ("brought", "brought to the bank", "deposited", "credited", "transferred in", "paid in", "credited back", "coming in", "coming into the account", "brought in", "brought into the account", "added to the account",
        "placed into the account", "deposited into the account", "credited to the account", "paid into the account", "placed in the account", "deposited to the account", "deposited in the account", "transferred into the account", "moved into the account", "brought to the account")},
    **{w: ("deposit", "wire") for w in ("wired in",)},
}
_HAPPENED: dict[str, str] = {  # active verbs whose subject is the money itself
    **{w: "light" for w in ("posted", "cleared", "occurred", "took place", "posted to the account", "cleared the account", "happened", "went through", "appear", "appears", "appeared", "showed up", "show up", "followed", "are shown", "is shown", "were shown", "post", "clear", "fell",
        "settled", "hit")},
    **{w: "deposit" for w in ("arrived", "came in", "came into the account", "entered the account", "hit the account", "arrived in the account", "reached the account", "flowed into the account", "came", "went in", "originated", "went into the account", "was added to the account", "flowed in", "moved into the account",
        "arrived at the account", "posted as a credit", "posted as credits")},
    **{w: "withdraw" for w in ("went out", "left the account", "left", "went", "flowed out of the account", "flowed out", "exited the account", "moved out of the account", "went out of the account", "left the account for", "left for", "flowed from the account", "moved out", "posted as a debit", "posted as debits")},
}
_ACTIVE: dict[str, tuple[str, str | None]] = {  # active verbs whose subject is a person, a firm or the account
    **{w: ("out", None) for w in ("sent", "sent out", "transferred", "remitted", "paid", "paid out", "disbursed", "transferred out", "moved", "sent on", "moved out", "sent in", "spent", "wrote", "issued", "drew", "paid in", "contributed", "originated", "provided", "forwarded", "directed", "routed")},
    **{w: ("back", None) for w in ("returned", "refunded", "repaid", "sent back", "paid back")},
    **{w: ("out", "wire") for w in ("wired", "wired out", "wire transferred", "wired in", "wired over")},
    **{w: ("in", None) for w in ("received", "collected", "took in", "had received", "got", "obtained", "brought in", "accepted", "took receipt of", "drew in", "was credited with", "was sent", "was paid")},
    **{w: ("deposit", None) for w in ("deposited",)},
    **{w: ("withdraw", None) for w in ("withdrew", "took out", "removed", "was debited", "was debited for")},
    **{w: ("withdraw", "cash_out") for w in ("cashed out",)},
    **{w: ("light", None) for w in ("made", "conducted", "completed", "executed", "initiated", "had", "recorded", "showed", "saw", "processed", "carried out", "performed")},
}
_BASE_FORMS: dict[str, tuple[str, str | None]] = {
    "send": ("out", None), "transfer": ("out", None), "pay": ("out", None), "wire": ("out", "wire"), "receive": ("in", None), "deposit": ("deposit", None), "withdraw": ("withdraw", None),
    "make": ("light", None), "conduct": ("light", None), "remit": ("out", None),
}
_INFINITIVES: dict[str, str] = {
    **{w: "light" for w in ("to clear", "to post", "to be posted", "to be made", "to be recorded", "to appear", "to occur", "to take place", "to be processed", "to be completed", "to clear the account", "to post to the account")},
    **{w: "deposit" for w in ("to be received", "to come in", "to arrive", "to be credited", "to be deposited", "to reach the account", "to enter the account", "to come into the account", "to be credited to the account")},
    **{w: "withdraw" for w in ("to be paid", "to go out", "to leave the account", "to be sent", "to be debited", "to be withdrawn", "to be sent out", "to be paid from the account", "to be sent from the account")},
}
_ING_FORMS: dict[str, tuple[str, str | None]] = {
    "sending": ("out", None), "transferring": ("out", None), "paying": ("out", None), "wiring": ("out", "wire"), "receiving": ("in", None), "depositing": ("deposit", None),
    "withdrawing": ("withdraw", None),
}

_CURRENCY_WORDS = {"usd": "USD", "eur": "EUR", "gbp": "GBP", "cad": "CAD", "aud": "AUD", "chf": "CHF", "jpy": "JPY", "mxn": "MXN", "inr": "INR", "usdc": "USDC", "pyusd": "PYUSD"}
_CODES = frozenset(COUNTRY_CODES.values())
_WAY_IN, _WAY_OUT = Cond("way", True), Cond("way", False)
_TRANSFER_KINDS = frozenset({"wire", "ach", "p2p", "book", "crypto"})


def _nouns() -> dict[str, tuple[str, tuple[tuple[Cond, ...], ...]]]:
    """Noun -> how to name it in a message, and what it can mean on file. The most natural meaning comes first."""
    table: dict[str, tuple[str, tuple[tuple[Cond, ...], ...]]] = {}

    def add(words: str, label: str, *meanings: tuple[Cond, ...]) -> None:
        for word in words.split("|"):
            table[word] = (label, meanings)

    add("deposit", "deposit", (_WAY_IN,), (_WAY_IN, Cond("labelled", "deposit")))
    add("credit|receipt", "credit", (_WAY_IN,))
    add("direct deposit", "direct deposit", (_WAY_IN, Cond("method", frozenset({"ach"}))))
    add("amount", "transaction", ())
    add("withdrawal", "withdrawal", (_WAY_OUT,), (_WAY_OUT, Cond("method", CASH_KINDS)), (_WAY_OUT, Cond("method", frozenset({"cash_withdrawal"}))))
    add("debit", "debit", (_WAY_OUT,))
    add("wire|wire transfer|wire payment|wire transaction", "wire", (Cond("method", frozenset({"wire"})),))
    add("check|cheque", "check", (Cond("method", frozenset({"check"})), _WAY_OUT), (Cond("method", frozenset({"check"})),))
    add("money order|cashier's check", "money order or cashier's check", (Cond("method", frozenset({"money_order"})),))
    add("payment", "payment", (Cond("not", Cond("method", CASH_KINDS | {"cash_out", "cash_in", "unclear", "fee"})),), (Cond("not", Cond("method", CASH_KINDS)),), ())
    add("transfer|funds transfer|remittance", "transfer", (Cond("transfer", None),), (), (Cond("method", frozenset({"wire"})),), (Cond("method", frozenset({"cash_out"})),))
    add("bank-transfer|transfer to a bank|transfer to bank", "bank transfer", (Cond("method", frozenset({"cash_out"})),), (Cond("transfer", None),))
    add("transaction|entry|item|posting|movement|account transaction", "transaction", ())
    add("purchase", "purchase", (_WAY_OUT,), (_WAY_OUT, Cond("method", frozenset({"card"}))))
    add("fee|service fee|service charge|charge", "fee", (Cond("method", frozenset({"fee"})),))
    add("ach", "ACH payment", (Cond("method", frozenset({"ach"})),))
    add("cash-out", "cash-out", (Cond("method", frozenset({"cash_out"})),), (Cond("words", ("cashout",)),), (Cond("words", ("cash", "out")),))
    add("p2p payment", "person-to-person payment", (Cond("method", frozenset({"p2p"})),))
    add("drawdown", "withdrawal", (_WAY_OUT,))
    add("disbursement", "payment", (_WAY_OUT,))
    add("inflow", "credit", (_WAY_IN,))
    add("outflow", "debit", (_WAY_OUT,))
    return table


_NOUNS = _nouns()
_PLURALS = {**{(n[:-1] + "ies" if n.endswith("entry") else n + "s"): n for n in _NOUNS}, "entries": "entry"}
_MASS = {  # money spoken of as a substance
    "cash": ("cash", ((Cond("method", CASH_KINDS),),)), "currency": ("cash", ((Cond("method", CASH_KINDS),),)), "funds": ("transaction", ((),)), "money": ("transaction", ((),)),
    "activity": ("transaction", ((),)),
}
_ADJECTIVES: tuple[tuple[tuple[str, ...], Cond], ...] = (
    (("cash", "currency"), Cond("method", CASH_KINDS)),
    (("wire", "wired", "wire transfer"), Cond("method", frozenset({"wire"}))),
    (("check",), Cond("method", frozenset({"check"}))),
    (("atm", "atm cash"), Cond("method", frozenset({"atm_withdrawal"}))),
    (("ach",), Cond("method", frozenset({"ach"}))),
    (("p2p", "person-to-person", "peer-to-peer"), Cond("method", frozenset({"p2p"}))),
    (("debit card", "credit card", "debit-card"), Cond("method", frozenset({"card"}))),
    (("card",), Cond("method", frozenset({"card", "merchant"}))),
    (("outgoing", "outbound"), _WAY_OUT),
    (("incoming", "inbound"), _WAY_IN),
    (("domestic",), Cond("cross", False)),
    (("international", "foreign", "cross-border", "overseas"), Cond("cross", True)),
    (("branch", "teller", "over-the-counter", "in-branch", "counter"), Cond("at_branch", True)),
    (("crypto", "cryptocurrency", "bitcoin"), Cond("method", frozenset({"crypto"}))),
    (("card sales", "card-sales", "merchant"), Cond("method", frozenset({"merchant"}))),
    (("euro", "eur"), Cond("currency", "EUR")),
    *(((word,), Cond("currency", code)) for word, code in (("gbp", "GBP"), ("cad", "CAD"), ("aud", "AUD"), ("chf", "CHF"), ("jpy", "JPY"), ("mxn", "MXN"), ("inr", "INR"), ("usdc", "USDC"), ("pyusd", "PYUSD"))),
    (("dollar", "u.s. dollar", "us dollar", "usd"), Cond("currency", "USD")),
)


_KIND_PHRASES = frozenset(tuple(p.split()) for phrases, _ in _ADJECTIVES for p in phrases)


def _is_a_kind(words: tuple[str, ...]) -> bool:
    """Whether the grammar reads these words as a kind of transaction by itself: "outgoing wire", "cash withdrawals"."""
    return not words or " ".join(words) in _NOUNS or " ".join(words) in _PLURALS or any(words[:n] in _KIND_PHRASES and _is_a_kind(words[n:]) for n in range(1, len(words) + 1))


def _vocabulary() -> frozenset[str]:
    words: set[str] = set()

    def gather(value: Any) -> None:
        if isinstance(value, str):
            words.update(value.split())
        elif isinstance(value, dict):
            for key in value:
                gather(key)
        elif isinstance(value, (tuple, list)):
            for part in value:
                gather(part)

    for name, value in list(globals().items()):
        if name.startswith("_") and name[1:].isupper():
            gather(value)
    return frozenset(words | set(
        "of the to from by at in on for with an a and or into onto out per as his her its their who which that following next same day days after before hour hours minute minutes week weeks month "
        "months period window span stood balance fell rose leaving bringing overdrawn negative consecutive straight times once twice amount amounts not never did any other than more less none no "
        "were was is are each every all both only just very over under averaged average exceeded exceed followed sole payee sender recipient belongs held business company one two three".split()
    ))


VOCABULARY = _vocabulary()


# ── Tokens ───────────────────────────────────────────────────────────────────────────────────────

_RAW_RE = re.compile(r"[^\W_]+(?:[.'&_/-][^\W_]+)*|\S")  # letters of any alphabet: "Société", "Müller"
_FACT_KINDS = {"MONEY": "M", "DAY": "D", "SPAN": "P", "TIME": "T", "PERCENT": "R", "NUMBER": "Q", "COUNTRY": "C", "ACCOUNT": "A", "CHECK_NUMBER": "K"}


# Two ways to say the same thing. The left side is read as the right side. A capital letter stands for an amount (M),
# a day (D), a period (P), a percentage (R) or a number (Q), and is kept. Only write a pair here when no sentence can
# become true or false by the exchange.
_SAME_AS: tuple[tuple[str, str], ...] = (
    *((f"{kind} balance", "balance") for kind in ("running", "ledger", "account", "posted", "book", "statement", "recorded", "daily", "account ledger", "account running", "account 's", "account 's running", "account 's ledger")),
    *((f"{kind} {end} balance", f"{end} balance") for kind in ("account", "ledger", "running", "account 's", "statement") for end in ("closing", "ending", "opening", "starting", "beginning")),
    ("closing account balance", "closing balance"), ("ending account balance", "closing balance"), ("closing ledger balance", "closing balance"), ("ending ledger balance", "closing balance"), ("ending balance", "closing balance"),
    ("final balance", "closing balance"), ("starting balance", "opening balance"), ("beginning balance", "opening balance"), ("balance of the account", "balance"), ("balance in the account", "balance"), ("balance on the account", "balance"),
    ("calendar day", "day"), ("calendar days", "days"), ("calendar week", "week"), ("calendar date", "date"), ("day period", "days period"),
    *((f"{day} {comma}inclusive", day) for day in "DP" for comma in ("", ", ")),
    *((f"{lead} {amount} of M", f"{lead} M") for lead in ("wired", "sent", "received", "paid", "transferred", "deposited", "withdrew", ",", "of", "totaling") for amount in ("the sum", "a sum", "the amount", "an amount")),
    ("equal to approximately", "approximately"), ("equal to about", "about"), ("equal to roughly", "roughly"), ("equal to nearly", "nearly"), ("equal to just over", "just over"), ("equal to just under", "just under"),
    ("the equivalent of approximately", "approximately"), ("equivalent to approximately", "approximately"), ("equivalent to about", "about"),
    ("although", "while"), ("even though", "while"), ("though", "while"), ("whereas", "while"), ("whilst", "while"),
    ("as well as", "and"), ("along with", "and"), ("together with", "and"), ("plus", "and"), ("in addition to", "and"),
    *((f"{lead} the period as a whole", "during the period") for lead in ("over", "for", "during", "across", "in")),
    *((f"at any {time} {lead} the {word}period{rest}", "during the period") for time in ("time", "point") for lead in ("during", "in", "within", "over") for word in ("", "review ") for rest in ("", " reviewed", " under review", " covered")),
    *((f"the {word}period {rest}", "the period") for word in ("", "review ", "statement ") for rest in ("covered by the export", "covered by the statement", "covered by the records", "covered by the review", "covered by this review", "covered by this report", "of the review",
                                                                                                    "of the export", "of the statement", "being reviewed", "of review", "shown in the export", "shown", "reviewed", "under review", "in question", "covered")),
    ("from all sources", ""), ("of all kinds", ""), ("of all types", ""), ("in the export provided", "in the export"), ("in the exported records", "in the export"), ("in the exported data", "in the export"), ("in the transaction export", "in the export"),
    ("in the wire export", "in the export"), ("in the transaction records", "in the records"), ("in the transaction history", "in the history"), ("in the statement period", "during the period"), ("on the export", "in the export"),
    ("by mobile device", "by mobile"), ("via mobile device", "by mobile"), ("by mobile deposit", "by mobile"), ("through mobile deposit", "by mobile"), ("via mobile deposit", "by mobile"), ("using a mobile device", "by mobile"), ("through the mobile app", "by mobile"),
    ("cash outs", "cash-outs"), ("cash-out transfers", "cash-outs"), ("cash-out transfer", "cash-out"), ("cashouts", "cash-outs"), ("cashout", "cash-out"), ("a cash out", "a cash-out"), ("instant cash out", "instant cash-out"), ("standard cash out", "standard cash-out"),
    ("person-to-person payments", "p2p payments"), ("person-to-person transfers", "p2p payments"), ("peer-to-peer payments", "p2p payments"), ("peer-to-peer transfers", "p2p payments"), ("person-to-person payment", "p2p payment"), ("peer-to-peer payment", "p2p payment"),
    ("person-to-person transfer", "p2p payment"), ("peer-to-peer transfer", "p2p payment"),
    ("was comprised of", "consisted of"), ("were comprised of", "consisted of"), ("was composed of", "consisted of"), ("were composed of", "consisted of"), ("was made up of", "consisted of"), ("were made up of", "consisted of"), ("comprised of", "consisting of"),
    ("made up of", "consisting of"), ("composed of", "consisting of"), ("comprising", "consisting of"),
    ("prior to the start of the period", "before the period"), ("a day later", "one day later"), ("the day after that", "one day later"), ("exactly one day", "one day"), ("just one day", "one day"), ("only one day", "one day"), ("just two days", "two days"), ("only two days", "two days"),
    ("one week later", "seven days later"), ("a week later", "seven days later"), ("two weeks later", "14 days later"), ("exactly one week later", "seven days later"), ("one week after", "seven days after"), ("a week after", "seven days after"), ("one week apart", "seven days apart"),
    ("within one day of each other", "within one day"), ("within two days of each other", "within two days"),
    *((f"{lead} {same} amount , M", f"{lead} M") for lead in ("for", "of", "in") for same in ("the same", "an identical", "the identical", "the exact same", "an equal")),
    *((f"{was} each {limit} M", f"{was} {limit} M") for was in ("were", "are") for limit in ("below", "under", "less than", "for less than", "over", "above", "more than", "for more than", "for under", "for over")),
    *((f"and the other {where}", f"and one {where}") for where in ("at", "to", "from", "for", "on", "in")), ("not one of", "none of"),
    *((f"{the}fees {of} {the2}{way} wires", f"{way} wire fees") for the in ("the ", "") for of in ("for", "on", "of") for the2 in ("the ", "") for way in ("outgoing", "incoming")),
    *((f"{who} never {did} more than M", f"no {what} exceeded M") for who in ("the customer", "the account holder", "the subject", "the account") for did, what in (("wired", "outgoing wire"), ("wired out", "outgoing wire"))),
    *((f"{who} never {did} more than M in cash", f"no {what} exceeded M") for who in ("the customer", "the account holder", "the subject") for did, what in (("deposited", "cash deposit"), ("withdrew", "cash withdrawal"))),
    ("of the dollar value of all", "of all"), ("percent of the dollar value of", "percent of"), ("percent of the dollar amount of", "percent of"), ("percent of the total amount of", "percent of"),
    ("leaving a net", "a net"), ("leaving net", "a net"), ("with a net", "a net"), ("no cash deposits and no cash withdrawals", "no cash deposits or withdrawals"), ("no cash deposits or cash withdrawals", "no cash deposits or withdrawals"),
    ("and the other Q", "and the remaining Q"), ("while the other Q", "while the remaining Q"), (", twice at", ", two at"), ("and twice at", "and two at"), (", once at", ", one at"), ("and once at", "and one at"),
    *((f"the most recent {what} before it", f"the most recent {what}") for what in ("cash deposit", "deposit", "incoming wire", "wire", "credit")),
    ("in the identical amount of", "in the amount of"), ("in the same amount of", "in the amount of"), *((f", each of which {had} the {memo}", f", each with the {memo}") for had in ("carried", "bore", "had", "included") for memo in ("memo", "note", "reference", "description")),
    *((f"were all {how}", "were each for") for how in ("paid in the amount of", "in the amount of", "for the amount of", "written for", "made for", "paid for")),
    ("transfers to bank accounts", "bank-transfers"), ("transfers to a bank account", "bank-transfers"), ("transfer to a bank account", "bank-transfer"), ("transfers to the bank", "bank-transfers"), ("transfers to external bank accounts", "bank-transfers"), ("bank transfers", "bank-transfers"), ("bank transfer", "bank-transfer"),
    *((f"{lead} the {word}review period as a whole", "during the review period") for lead in ("over", "for", "during", "across", "in") for word in ("", "entire ", "full ")), *((f"{lead} the {word} review period", "during the review period") for lead in ("over", "for", "during", "across", "in", "of") for word in ("full", "entire", "whole")),
    ("of the review period", "during the review period"), ("was one of M", "was for M"), ("each time in the amount of", "each in the amount of"), ("each time for", "each for"),
    *((f"{what} from {who}", what) for what in ("cash deposit", "cash deposits", "check deposit", "check deposits") for who in ("the customer", "the account holder", "the subject", "the client", "the member")),
    (", bringing in M", ", totaling M"), ("of all the money received", "of all money received"), ("of all the money sent", "of all money sent"), ("of the money received", "of all money received"),
    *((f"check {what}", "check paid") for what in ("to clear the account", "to clear", "that cleared the account", "that cleared")), *((f"checks {what}", "checks paid") for what in ("to clear the account", "to clear", "that cleared the account", "that cleared")),
    ("check paid was number", "check paid was check number"), ("check was number", "check was check number"),
    (", namely N", ": N"), ("branches of the bank", "branches"), ("branch of the bank", "branch"), *((f", or M {tail}", f", totaling M {tail}") for tail in ("in all", "in total", "altogether", "overall")), ("were worth", "were for"), ("was worth", "was for"),
    ("drawn by", "written by"),  # a check drawn by somebody came from them, and is no withdrawal
    ("each one", "each"), ("sent with the note", "with the note"), ("sent with the memo", "with the memo"), ("sent with a note of", "with a note of"), ("had an average value of M", "averaged M"), ("had an average of M", "averaged M"),
    *((f"{noun} {over} M", f"{noun} of {meant} M") for noun in ("wire", "wires", "deposit", "deposits", "withdrawal", "withdrawals", "transfer", "transfers", "payment", "payments", "check", "checks", "transaction", "transactions", "purchase", "purchases")
      for over, meant in (("over", "more than"), ("above", "more than"), ("exceeding", "more than"), ("in excess of", "more than"), ("greater than", "more than"), ("larger than", "more than"), ("that exceeded", "more than"), ("that was over", "more than"),
                          ("under", "less than"), ("below", "less than"), ("smaller than", "less than"), ("less than", "less than"))),
    ("all told ,", "in total ,"), ("all told", "in total"), ("P alone", "P"), ("D alone", "D"), ("exactly two weeks later", "two weeks later"), ("exactly one week later", "one week later"), ("exactly one day later", "one day later"),
    ("took M in cash out of the account", "totaled M"), ("took M out of the account", "totaled M"),
    ("was the beneficiary of", "received"), ("was the recipient of", "received"), ("was the source of", "sent"), ("was the originator of", "sent"), ("was the sender of", "sent"),
    ("with a combined value of", "totaling"), ("with an aggregate value of", "totaling"), ("with a total value of", "totaling"), ("worth M in total", "totaling M"),
    ("percent of the value of", "percent of"), ("percent of the total value of", "percent of"), ("of the value of all", "of all"), ("twice the sum of the", "twice the"), ("twice the total of the", "twice the"),
    ("was assessed on each", "was charged for each"), ("was assessed for each", "was charged for each"), ("was charged on each", "was charged for each"), ("were assessed on each", "were charged for each"), ("M in wire fees", "M"),
    ("cash of M was", "M in cash was"), ("cash of M were", "M in cash were"),
    ("the larger of the two", "the largest of the two"), ("the smaller of the two", "the smallest of the two"), ("the bigger of the two", "the largest of the two"),
    ("on the day after the", "the day after the"), ("on the day following the", "the day after the"), ("on the day before the", "the day before the"), ("on the day after a", "the day after a"),
    ("the identical amount", "the same amount"), ("identical in amount", "in the same amount"), ("of equal size", "of equal amounts"), ("equal in amount", "in equal amounts"), ("of the same size", "of equal amounts"),
    ("pair of", "two"), ("a pair of", "two"), ("withdrawals and debits", "debits"), ("debits and withdrawals", "debits"), ("withdrawals and other debits", "debits"), ("deposits and credits", "credits"), ("credits and deposits", "credits"), ("deposits and other credits", "credits"),
    ("money coming in", "credits"), ("money going out", "debits"), ("total outgoings", "total debits"), ("outgoings", "debits"), ("one or more", "at least one"), ("no fewer than", "at least"), ("not a single", "no"), ("a handful of", "several"),
    ("each time with the memo", "each with the memo"), ("each time with the note", "each with the note"), ("every time with the memo", "each with the memo"), ("reduced it to", "reduced the balance to"), ("brought it down to", "reduced the balance to"), ("brought it to", "brought the balance to"),
    ("leaving it at", "leaving a balance of"), ("dropped it to", "reduced the balance to"), ("raised it to", "raised the balance to"), ("took it to", "took the balance to"), ("lowered it to", "reduced the balance to"),
    ("in currency transactions", "in cash"), ("in the form of cash", "in cash"), ("in the form of currency", "in cash"), ("made up entirely of cash", "in cash"),
    ("on that same date", "on the same day"), ("on the same date", "on the same day"), ("on that very day", "on the same day"), ("the same calendar day", "the same day"), ("the very same day", "the same day"), ("that same date", "that same day"),
    ("by way of", "by"), ("by means of", "by"), ("in the course of", "during"), ("during the course of", "during"), ("over the course of", "over"), ("throughout the course of", "during"),
    ("a total amount of", "a total of"), ("a total sum of", "a total of"), ("an aggregate amount of", "a total of"), ("a cumulative total of", "a total of"), ("a combined amount of", "a total of"), ("a combined sum of", "a total of"), ("a total value of", "a total of"), ("a cumulative", "a combined"),
    ("in excess of", "more than"), ("no greater than", "at most"), ("no less than", "at least"), ("the entirety of", "all of"), ("in its entirety", "in all"), ("a grand total of", "a total of"), ("an overall total of", "a total of"),
    ("from a low of", "from"), ("to a high of", "to"), ("running from", "ranging from"), ("a lone", "a single"), ("receive a single", "receive any"), ("receive even one", "receive any"),
    ("representing M", "totaling M"), ("amounting to M", "totaling M"), ("adding up to M", "totaling M"), ("coming to M", "totaling M"), ("and a further M", "and M"), ("and an additional M", "and M"),
    *((f"{link} together {verb} M", "totaling M") for link in ("that", "which", ", which", ", and") for verb in ("amounted to", "came to", "totaled", "totalled", "added up to", "were worth")),
    *((f", and together they {verb} M", ", totaling M") for verb in ("amounted to", "came to", "totaled", "totalled", "added up to", "were worth")),
    ("appear after", "were posted after"), ("appears after", "was posted after"), ("appeared after", "were posted after"),
    *((f"with a {note} {reads}", f"with the {note}") for note in ("note", "memo") for reads in ("that read", "that reads", "reading", "that said", "saying")),
    *((f"across Q {what}", f"in Q {what}") for what in ("transactions", "wires", "payments", "transfers", "deposits", "withdrawals")),
    *((f"took M out of {what}", f"withdrew M from {what}") for what in ("an atm", "the atm")), ("took out M in cash", "withdrew M in cash"), ("took M in cash out of the account", "withdrew M in cash"), ("took M out in cash", "withdrew M in cash"),
    ("debited the account", "was paid"), ("each time for exactly M", "each for M"), ("each time for M", "each for M"), ("each time in the amount of M", "each for M"),
    *((f"against {word}{side} of M", f"and {side} totaled M") for word in ("", "total ") for side in ("debits", "credits", "withdrawals", "deposits")),
    ("and the related fee", "and its fee"), ("and the associated fee", "and its fee"), ("and the accompanying fee", "and its fee"), ("each paid in the amount of M", "each for M"), ("each paid for M", "each for M"),
    *((f"to {what} {at}", "to") for what in ("accounts", "an account", "bank accounts", "a bank account") for at in ("at", "held at", "maintained at")), ("from an account at", "from"), ("from accounts at", "from"),
    ("were always conducted", "were conducted"), ("was always conducted", "was conducted"), ("were always made", "were made"), ("were always sent", "were sent"), ("was always sent", "was sent"),
    ("originating from", "from"), ("coming from", "from"), ("sourced from", "from"), ("destined for", "to"), ("bound for", "to"), ("sent on to", "sent to"), ("made out in favor of", "payable to"), ("in favour of", "to"), ("drawn payable to", "payable to"),
)
_TOKEN_KINDS = frozenset("MDPRQ")
_BY_FIRST_WORD: dict[str, list[tuple[tuple[str, ...], tuple[str, ...]]]] = {}
for _said, _meant in sorted(((tuple(a.split()), tuple(b.split())) for a, b in _SAME_AS), key=lambda pair: -len(pair[0])):
    _BY_FIRST_WORD.setdefault(_said[0], []).append((_said, _meant))


def _plainer(tokens: list[Token]) -> list[Token]:
    """The same sentence with fewer ways of saying things. Every word keeps the place it has in the report."""
    out: list[Token] = []
    i = 0
    while i < len(tokens):
        token = tokens[i]
        for said, meant in (*_BY_FIRST_WORD.get(token.text if token.kind in ("w", ",", "Q") else "", ()), *(_BY_FIRST_WORD.get(token.kind, ()) if token.kind in _TOKEN_KINDS else ())):
            run = tokens[i : i + len(said)]
            if meant == ("and",) and i == 0:
                continue  # "In addition to the checks, ..." opens a sentence and joins nothing
            if len(run) == len(said) and all((t.kind == word) if word in _TOKEN_KINDS else (t.text == word and t.kind not in ("N", "A", "K")) for t, word in zip(run, said, strict=True)):
                kept = {t.kind: t for t in run if t.kind in _TOKEN_KINDS}
                for n, word in enumerate(meant):
                    begin = run[n].start if n < len(run) else run[-1].start
                    out.append(kept[word] if word in kept else Token("Q" if word.isdigit() else "w" if word[0].isalnum() or word[0] == "'" else word[0], word, begin, run[-1].end if n == len(meant) - 1 else run[min(n, len(run) - 1)].end,
                                                                     fact=Fact("NUMBER", begin, run[-1].end, word=word, amount=Decimal(word)) if word.isdigit() else None))
                    if word in ("one", "two", "seven"):
                        out[-1] = replace(out[-1], kind="Q", fact=Fact("NUMBER", begin, run[-1].end, word=word, amount=Decimal({"one": 1, "two": 2, "seven": 7}[word])))
                i += len(said)
                break
        else:
            out.append(token)
            i += 1
    return out


_LEADS_ON = frozenset({"to", "at", "from", "by", "as", "follows", "in", "on"})
_TITLES = frozenset({"mr", "mrs", "ms", "mx", "miss", "dr", "prof", "messrs"})


def tokenize(flat: str, start: int, end: int, facts: Sequence[Fact], records: Records) -> list[Token]:
    """Cut a sentence into amounts, dates, names on file, and single words."""
    values = {f.start: f for f in facts if f.kind in _FACT_KINDS}
    out: list[Token] = []
    position = start
    while position < end:
        if flat[position].isspace():
            position += 1
            continue
        named = _name_at(flat, position, end, records)
        fact = values.get(position)
        if named is not None and fact is not None and fact.kind == "COUNTRY" and named[0] <= fact.end:
            named = None  # "in Panama", where the wire's description reads "... SA PANAMA CITY PANAMA"
        if named is not None and (fact is None or named[0] >= fact.end):
            stop, name = named
            out.append(Token("N", flat[position:stop].lower(), position, stop, name=name))
            position = stop
            if flat[stop : stop + 2].lower() == "'s":
                out.append(Token("w", "'s", stop, stop + 2))
                position = stop + 2
        elif fact is not None:
            own = None
            if fact.kind == "ACCOUNT":
                own = Name(HOME, "the account") if records.owns_number(fact.word, flat[fact.start : fact.end]) else records.find_number(fact.word)
            out.append(Token(_FACT_KINDS[fact.kind], flat[fact.start : fact.end].lower(), fact.start, fact.end, fact=fact, name=own))
            position = fact.end
            if fact.kind in ("DAY", "SPAN") and flat[position : position + 2].lower() == "'s":
                out.append(Token("w", "'s", position, position + 2))
                position += 2
        else:
            m = _RAW_RE.match(flat, position, end)
            assert m is not None
            stop = m.end()
            word = m.group(0).lower()
            for tail in ("'s", "n't"):
                if word.endswith(tail) and len(word) > len(tail) and not any(k.endswith(word) for k in ("cashier's",)):
                    stop -= len(tail)
                    out.append(Token("w", word[: -len(tail)], position, stop))
                    out.append(Token("w", "not" if tail == "n't" else tail, stop, stop + len(tail)))
                    stop += len(tail)
                    break
            else:
                out.append(Token("w" if word[0].isalnum() else word[0], word, position, stop, capitals=m.group(0).isupper()))
            position = stop
    return _plainer(_without_titles(out))


def _without_titles(tokens: list[Token]) -> list[Token]:
    """ "Mr. Smith" is Smith. How the report addresses somebody is not compared with anything."""
    out: list[Token] = []
    for token in tokens:
        if token.kind == "N" and token.name is not None and not token.name.place and out:
            dotted = len(out) > 1 and out[-1].text == "."
            title = out[-2] if dotted else out[-1]
            if title.kind == "w" and title.text.rstrip(".") in _TITLES:
                del out[-2 if dotted else -1 :]
                token = replace(token, start=title.start)
        out.append(token)
    return out


def _name_at(flat: str, position: int, end: int, records: Records) -> tuple[int, Name] | None:
    words: list[str] = []
    stops: list[int] = []
    capital: list[bool] = []
    cursor = position
    first = _RAW_RE.match(flat, position, end)
    if first is not None and (known := records.find_id(first.group(0).removesuffix("'s"))) is not None:
        return position + len(first.group(0).removesuffix("'s")), known
    while len(words) < 9:
        m = _RAW_RE.match(flat, cursor, end)
        if m is None or not m.group(0)[0].isalnum():
            break
        token = m.group(0)
        owned = token.endswith("'s")
        body = token[:-2] if owned else token
        parts = name_words(body)
        for part in parts:
            words.append(part)
            stops.append(cursor + len(body))
            capital.append(body[0].isupper() or body[0].isdigit() or body.lower() in ("of", "and", "the"))
        cursor = m.end()
        gap = re.match(r"\s+&\s+|\s+|,\s+(?=(?:Inc|LLC|Ltd|Corp|Co|SA|LP)\b)|\.\s+(?=[A-Z])", flat[cursor:end])
        if gap is None:
            break
        cursor += gap.end()
    if not words:
        return None
    found = records.find_name(words, capital)
    if found is None:
        return None
    size, name = found
    if size < len(stops) and stops[size] == stops[size - 1]:
        return None
    stop = stops[size - 1]
    if flat[stop : stop + 1] == "." and re.search(r"\b(?:Inc|Ltd|Corp|Co)$", flat[position:stop]) and stop + 1 < end:
        stop += 1
    if (form := _FOREIGN_FORM_RE.match(flat, stop, end)) is not None:
        stop = form.end()
    return stop, name


# How firms abroad are written after their name: "Ostrovia Metals Sp. z o.o.", "Delmar S.A."
_FOREIGN_FORM_RE = re.compile(r"(?:(?<=[Ss]p)\.?\s+z\s*o\.?\s?o\.?|,?\s+(?:Sp\.?\s+z\s*o\.?\s?o\.?|S\.A\.|S\.r\.l\.|S\.p\.A\.|B\.V\.|N\.V\.|A\.S\.|S\.L\.|a\.s\.|s\.r\.o\.))(?=[\s,;:)]|$)")


# ── The grammar ──────────────────────────────────────────────────────────────────────────────────

_Found = Iterator[tuple[Bits, int]]
_MAX_STEPS = 60_000


class _Shared:
    """The results of one reading step, kept so that a second look at the same place costs nothing."""

    __slots__ = ("broken", "made", "source")

    def __init__(self, source: Iterator[Any]) -> None:
        self.source: Iterator[Any] | None = source
        self.made: list[Any] = []
        self.broken = False

    def __iter__(self) -> Iterator[Any]:
        index = 0
        while True:
            if index < len(self.made):
                yield self.made[index]
                index += 1
            elif self.source is None:
                return
            else:
                try:
                    self.made.append(next(self.source))
                except StopIteration:
                    self.source = None
                except TooLong:  # cut off in the middle: what was found so far must not pass for all there is
                    self.source, self.broken = None, True
                    raise


_P = ParamSpec("_P")
_T = TypeVar("_T")


def _remembered(step: Callable[_P, Iterator[_T]]) -> Callable[_P, Iterator[_T]]:
    """Keep the results of a step for each place it is tried at. A step depends on its arguments and the words alone."""
    name = step.__name__

    @wraps(step)
    def again(*args: _P.args, **options: _P.kwargs) -> Iterator[_T]:
        parser: Any = args[0]
        # What was said before is compared by identity: it is the same object for as long as this parser lives.
        key = (name, *(id(a) if isinstance(a, (tuple, Bits)) and a else a for a in args[1:]), *options.items())
        kept = parser.memory.get(key)
        if kept is None or kept.broken:
            kept = parser.memory[key] = _Shared(step(*args, **options))
            parser.kept_alive.append(args[1:])
        found: Iterator[_T] = iter(kept)
        return found

    return again


class Parser:
    """Every way to read a run of tokens as claims. Methods yield `(what was read, next position)`."""

    def __init__(self, tokens: Sequence[Token], *, printed: Callable[[Sequence[str]], bool], home_known: bool, pronoun_safe: bool, memo_words: frozenset[str], inherited: Group | None = None, period: Cond | None = None,
                 account_words: frozenset[str] = frozenset()) -> None:
        self.t = tokens
        self.n = len(tokens)
        self.printed = printed
        self.home_known = home_known
        self.pronoun_safe = pronoun_safe
        self.memo_words = memo_words
        self.account_words = account_words
        self.inherited = inherited
        self.inherited_period = period
        self.steps = 0
        self.memory: dict[Any, _Shared] = {}
        self.kept_alive: list[Any] = []
        self._phrases: dict[tuple[int, tuple[str, ...]], int] = {}

    # ── small steps ──

    def kind(self, i: int) -> str:
        return self.t[i].kind if i < self.n else ""

    def text(self, i: int) -> str:
        return self.t[i].text if i < self.n else ""

    def p(self, i: int, phrases: tuple[str, ...]) -> int:
        """Position after the longest of these phrases at `i`, or 0."""
        self.steps += 1
        if self.steps > _MAX_STEPS:
            raise TooLong
        key = (i, phrases)
        known = self._phrases.get(key)
        if known is not None:
            return known
        best = 0
        first = self.text(i)
        for phrase in phrases:
            if not phrase.startswith(first) or not first:
                continue
            words = phrase.split()
            j = i
            for word in words:
                if j < self.n and self.t[j].kind not in ("M", "D", "P", "T", "R", "N", "A", "K") and self.t[j].text == word:
                    j += 1
                elif j < self.n and self.t[j].kind == "Q" and self.t[j].text == word:
                    j += 1
                elif word.endswith("'s") and j + 1 < self.n and self.t[j].text == word[:-2] and self.t[j + 1].text == "'s":
                    j += 2
                elif word.startswith(",") and j < self.n and self.t[j].text == ",":
                    j += 1
                else:
                    break
            else:
                best = max(best, j)
        self._phrases[key] = best
        return best

    def w(self, i: int, *phrases: str) -> int:
        return self.p(i, phrases)

    def verb(self, i: int, table: dict[str, Any]) -> Iterator[tuple[str, Any, int]]:
        """The verb at `i`, if this table has it: its words, what the table says of it, and the position after it."""
        if j := self.p(i, tuple(table)):
            words = self.words(i, j)
            yield words, table[words], j

    def at(self, i: int) -> int:
        """Where token `i` starts in the text."""
        return self.t[i].start if i < self.n else self.t[-1].end

    def to(self, j: int) -> int:
        """Where the token before `j` ends in the text."""
        return self.t[j - 1].end

    def index_at(self, start: int) -> int:
        return next((i for i, t in enumerate(self.t) if t.start >= start), 0)

    def is_end(self, i: int) -> bool:
        rest = self.t[i:]
        if rest and rest[-1].kind == ":":  # "Wire transfers were sent to:", with the list on the lines below
            return all(t.kind in ".;!,:" or t.text in _LEADS_ON for t in rest)
        return all(t.kind in ".;!," for t in rest)

    def words(self, i: int, j: int) -> str:
        return " ".join(t.text for t in self.t[i:j])

    def comma(self, i: int, j: int) -> int:
        """Where the first comma stands among tokens `i` to `j`. Those inside dates and amounts are no tokens of their own."""
        return next((t.start for t in self.t[i:j] if t.kind == ","), -1)

    def in_turn(self, j: int, *also: str) -> tuple[int, tuple[Cond, ...]]:
        """Step over "then", "also", "subsequently". Those that put one event after another become a condition."""
        found: tuple[Cond, ...] = ()
        while k := self.w(j, *_THEN, *_ALSO, *also):
            if self.p(j, _THEN) == k:
                found = (*found, Cond("order", "after", self.at(j), self.to(k)))
            j = k
        return j, found

    def _place_noun(self, j: int, k: int) -> tuple[Cond, ...]:
        """ "the Elmwood ATM" and "the Elmwood branch" are not the same place."""
        noun = self.words(j, k)
        kind = "branch" if noun in _BRANCH_NOUNS else "atm" if noun in _ATM_NOUNS else ""
        return (Cond("place_is", kind, self.at(j), self.to(k)),) if kind else ()

    def _party_noun(self, j: int, k: int, side: str) -> tuple[Cond, ...]:
        """ "to an individual", "from companies": the records must show which it is."""
        nouns = set(self.words(j, k).split())
        kind = "person" if nouns & _PERSON_NOUNS else "company" if nouns & _FIRM_NOUNS else ""
        return (Cond("party_is", (kind, side), self.at(j), self.to(k)),) if kind else ()

    # ── amounts and numbers ──

    @_remembered
    def value(self, i: int) -> Iterator[tuple[Value, int]]:
        near, bound, j = False, "", i
        while True:
            if (k := self.w(j, "the")) and self.kind(k) == "M" and (m := self.p(k + 1, _LIMIT)) and bound:
                fact = self.t[k].fact
                if fact is not None and not fact.problem:
                    yield Value(fact.amount, fact.currency, self.at(i), self.to(m), near, bound, fact.whole_dollars), m
                return
            if k := self.p(j, _UNDER):
                near, bound = True, "under"
            elif k := self.p(j, _OVER):
                near, bound = True, "over"
            elif k := self.p(j, _AT_LEAST):
                bound = "at_least"
            elif k := self.p(j, _AT_MOST):
                bound = "at_most"
            elif k := self.p(j, _UNDER_FAR):
                bound = "under"
            elif k := self.p(j, _OVER_FAR):
                bound = "over"
            elif k := self.p(j, _ABOUT):
                near = True
            else:
                break
            j = k
        if k := self.w(j, "that amount", "this amount", "that figure", "that threshold", "that sum"):
            for earlier in reversed([t.fact for t in self.t[:i] if t.kind == "M"][-3:]):
                if earlier is not None and not earlier.problem and bound:
                    yield Value(earlier.amount, earlier.currency, self.at(i), self.to(k), near, bound, earlier.whole_dollars), k
        times = {"twice": 2, "double": 2, "triple": 3, "three times": 3, "four times": 4, "five times": 5, "half": 0}
        if (k := self.w(j, *times)) and (m := self.w(k, "that amount", "that sum", "that figure", "that", "the amount", "as much")) and (earlier := next((t.fact for t in reversed(self.t[:i]) if t.kind == "M"), None)) is not None and not earlier.problem:
            size = times[self.words(j, k)]
            yield Value(earlier.amount * size if size else earlier.amount / 2, earlier.currency, self.at(i), self.to(m), near, bound, earlier.whole_dollars), m
        if self.kind(j) != "M":
            return
        fact = self.t[j].fact
        assert fact is not None
        k = j + 1
        if not bound and (m := self.w(k, "or more", "or higher", "or greater", "or above")):
            k, bound = m, "at_least"
        elif not bound and (m := self.w(k, "or less", "or lower", "or below", "or under")):
            k, bound = m, "at_most"
        if fact.problem:
            return
        yield Value(fact.amount, fact.currency, self.at(i), self.to(k), near, bound, fact.whole_dollars), k

    def number(self, i: int) -> tuple[int, int] | None:
        if self.kind(i) == "Q":
            fact = self.t[i].fact
            assert fact is not None
            return int(fact.amount), i + 1
        return None

    def values(self, i: int) -> Iterator[tuple[tuple[Value, ...], int]]:
        """Two or more plain amounts: "$9,800, $9,500 and $9,900"."""
        found: list[Value] = []
        j = i
        while True:
            one = next(self.value(j), None)
            if one is None or one[0].bound:
                return
            found.append(one[0])
            j = one[1]
            if len(found) > 1:
                yield tuple(found), j
            k = self.w(j, ", and", ",", "and", "; and", ";")
            if not k:
                return
            j = k

    def days(self, i: int) -> Iterator[tuple[tuple[Token, ...], int]]:
        found: list[Token] = []
        j = i
        while self.kind(j) == "D":
            found.append(self.t[j])
            j += 1
            if len(found) > 1:
                yield tuple(found), j
            k = self.w(j, ", and", ",", "and again on", "and on", "and", "; and", ";", ", on")
            if not k:
                return
            j = k

    # ── when ──

    def _day_cond(self, i: int, *, week: bool = False) -> Cond | None:
        fact = self.t[i].fact
        if fact is None or fact.first is None or fact.last is None or fact.problem:
            return None
        last = fact.first + timedelta(days=6) if week and fact.first == fact.last else fact.last
        return Cond("day", (fact.first, last), self.t[i].start, self.t[i].end)

    @_remembered
    def when(self, i: int) -> _Found:
        start = self.at(i)
        j = self.w(i, "on or about", "on", "dated", "covering", "in", "during", "for", "over", "throughout", "within", "of", "as of", "during the month of", "in the month of", "over the months of", "during the months of") or i
        if k := self.w(j, "the period", "the month of", "the period of", "the months of"):
            j = k
        if self.kind(j) in ("D", "P") and (cond := self._day_cond(j)) is not None:
            yield Bits((replace(cond, start=start),)), j + 1
        if self.kind(j) == "D" and i != j or self.kind(i) == "D":
            for days, k in self.days(j):
                conds = [self._day_cond(self.t.index(d)) for d in days]
                if all(c is not None for c in conds):
                    yield Bits(lists=(Items(tuple((c,) for c in conds if c is not None), self.at(j), self.to(k)),)), k
        if (j := self.w(i, "in the week of", "during the week of", "over the week of", "the week of")) and self.kind(j) in ("D", "P") and (cond := self._day_cond(j, week=True)):
            yield Bits((replace(cond, start=start),)), j + 1
        if (j := self.w(i, "in the", "over the", "during the", "within the")) and (found := self.number(j)) and (k := self.w(found[1], "days", "day period", "calendar days")) and self.kind(k) == "P":
            if (cond := self._day_cond(k)) is not None:
                yield Bits((cond,), (Measure("length", found[0], start, self.to(k)),)), k + 1
        if j := self.p(i, _WHOLE_PERIOD):
            yield Bits(), j
        if (j := self.w(i, "for the month", "during the month", "in the month", "over the month", "that month", "for that month")) and self.text(j) != "of":
            yield Bits((Cond("one_month", None, start, self.to(j)),)), j  # the whole period, when the file covers a single month
        for words in (("by the end of", "by the close of", "by", "as of the end of"), ("at the end of", "at the close of")):
            if j := self.p(i, words):
                for ahead, days in _each(((("the following day", "the next day", "the day after"), 1), (("that day", "the same day", "that same day", "the day"), 0))):
                    if k := self.p(j, ahead):
                        yield Bits((Cond("rel", Rel(days, days, "day"), start, self.to(k)),)), k
        if (j := self.w(i, "at the end of", "at the close of", "as of the end of", "at close of business on", "at the close of business on")) and self.kind(j) == "D" and (cond := self._day_cond(j)) is not None:
            yield Bits((replace(cond, start=start),)), j + 1
        if (j := self.w(i, "at the end of", "at the close of", "as of the end of", "by the end of", "at month-end", "at the end of the month of")) and self.kind(j) == "P" and (cond := self._day_cond(j)) is not None:
            yield Bits((Cond("day", (date.min, cond.value[1]), start, self.to(j + 1)),)), j + 1  # the last moment of that month
        if (j := self.w(i, "from", "beginning")) and self.kind(j) == "D" and (k := self.w(j + 1, "onward", "onwards", "on", "forward")) and (cond := self._day_cond(j)) is not None:
            yield Bits((Cond("day", (cond.value[0], date.max), start, self.to(k)),)), k
        if (j := self.w(i, "beginning", "beginning on", "starting", "starting on")) and self.kind(j) == "D" and (k := self.w(j + 1, "and ending", "and ending on", "and ended", "and ending with")) and self.kind(k) == "D":
            opened, closed = self._day_cond(j), self._day_cond(k)
            if opened is not None and closed is not None:
                yield Bits((Cond("day", (opened.value[0], closed.value[1]), start, self.to(k + 1)),)), k + 1
        if (j := self.w(i, "on both")) and self.kind(j) == "D":
            for pair, k in self.days(j):
                both = [self._day_cond(self.t.index(d)) for d in pair]
                if len(pair) == 2 and all(c is not None for c in both):
                    yield Bits(lists=(Items(tuple((c,) for c in both if c is not None), self.at(j), self.to(k)),)), k
        if (j := self.w(i, "going into", "heading into", "coming into")) and self.kind(j) in ("D", "P") and (cond := self._day_cond(j)) is not None:
            yield Bits((Cond("day", (date.min, cond.value[0] - timedelta(days=1)), start, self.to(j + 1)),)), j + 1
        for words, side in _each(((("before", "prior to"), "before"), (("after",), "after"), (("since", "from", "beginning on", "starting on"), "since"), (("through", "by", "until", "up to", "up until", "by the end of", "through the end of", "by the close of", "at the close of", "as of the close of"), "until"))):
            if (j := self.p(i, words)) and self.kind(j) == "D" and (cond := self._day_cond(j)) is not None:
                first, last = cond.value
                low, high = {"before": (date.min, first - timedelta(days=1)), "after": (last + timedelta(days=1), date.max), "since": (first, date.max), "until": (date.min, last)}[side]
                yield Bits((Cond("day", (low, high), start, self.t[j].end),)), j + 1
        yield from self._relative(i)
        yield from self._clock(i)
        yield from self._part_of_day(i)
        yield from self._spread(i)

    def _relative(self, i: int) -> _Found:
        start = self.at(i)

        def done(low: int, high: int, unit: str, j: int, anchor: Any = None) -> tuple[Bits, int]:
            return Bits((Cond("rel", Rel(low, high, unit, anchor), start, self.to(j)),)), j

        if j := self.w(i, "on the same day", "the same day", "that same day", "that day", "on that day", "same day", "on that date", "on that same day", "the very same day", "on the very same day", "on the same date"):
            yield done(0, 0, "day", j)
        if j := self.w(i, "later that day", "later the same day", "later that same day", "later on the same day", "later on that day"):
            yield Bits((Cond("rel", Rel(0, 0, "day"), start, self.to(j)), Cond("order", "later that day", start, self.to(j)))), j
        if (j := self.w(i, "the day before", "one day before", "the day prior", "the day after", "the day following")) and (self.is_end(j) or self.text(j) in (",", ";", "and", ")")):  # "..., the day after Solvane wired in $64,400" says after what
            ahead = self.text(j - 1) in ("before", "prior")
            yield done(-1 if ahead else 1, -1 if ahead else 1, "day", j)
        if j := self.w(i, "one day earlier", "the previous day", "the preceding day", "a day earlier", "on the previous day", "on the preceding day", "the prior day"):
            yield done(-1, -1, "day", j)
        if j := self.w(i, "the following day", "the next day", "the very next day", "on the following day", "on the next day", "one day later", "a day later", "on the very next day", "the next business day", "the day immediately after"):
            yield done(1, 1, "day", j)
        for morning in ("the next morning", "the following morning", "on the following morning"):
            if j := self.p(i, (morning,)):
                yield Bits((Cond("rel", Rel(1, 1, "day"), start, self.to(j)), Cond("time", (0, 719, ""), start, self.to(j)))), j
        if j := self.w(i, "within the hour", "within an hour", "within one hour"):
            yield done(0, 60, "minute", j)
        if j := self.w(i, "on the same day that", "the same day that", "on the same day on which", "the same day on which", "on the day that", "the day that", "the same day when", "on the day when", "on the same date that", "the same date that", "the same date as", "on the same date as"):
            for anchor, k in self._event(j):
                yield done(0, 0, "day", k, anchor)
        if (j := self.w(i, "in the", "within the", "over the", "during the", "in the first")) and (told := self.number(j)) and (k := self.w(told[1], "days", "day")) and (m := self.w(k, "after", "following", "before", "preceding", "that followed")):
            ahead = self.text(m - 1) in ("before", "preceding")
            for anchor, q in self._event(m):
                yield done(-told[0] if ahead else 0, 0 if ahead else told[0], "day", q, anchor)
        if (j := self.w(i, "over the next", "within the next", "in the next", "during the next", "over the following", "within the following", "in the following", "during the following", "over the ensuing")) and (told := self.number(j)) and (k := self.w(told[1], "days", "day")):
            yield done(0, told[0], "day", k)
        for words, sign in _each(((("the day after", "one day after", "a day after", "the day following"), 1), (("the day before", "one day before", "a day before", "a day ahead of", "one day ahead of", "the day prior to"), -1), (("on the same day as", "the same day as"), 0))):
            if j := self.p(i, words):
                for anchor, k in self._event(j):
                    yield done(sign, sign, "day", k, anchor)
        for words, low, high in _each(((("after", "following", "once", "subsequent to"), 0, 36_500), (("shortly after", "soon after", "shortly following", "immediately after", "immediately following"), 0, 3),
                                 (("before", "prior to", "ahead of"), -36_500, 0), (("shortly before", "just before", "immediately before"), -3, 0))):
            if j := self.p(i, words):
                for anchor, k in self._event(j):
                    yield done(low, high, "order", k, anchor)
        limit = self.w(i, "less than", "under", "within", "no more than", "not more than", "in less than", "in under")
        exactly = self.w(i, "just", "only", "a mere", "barely")  # "only three days after" are three, and not at most three
        j = limit or exactly or i
        found = (1, j + 1) if self.text(j) in ("a", "an", "one") else self.number(j)
        if found is not None:
            size, j = found
            unit = next(((u, k) for u, words in (("day", ("days", "day")), ("week", ("weeks", "week")), ("hour", ("hours", "hour")), ("minute", ("minutes", "minute"))) if (k := self.p(j, words))), None)
            if unit is not None:
                scale, name = {"day": (1, "day"), "week": (7, "day"), "hour": (60, "minute"), "minute": (1, "minute")}[unit[0]]
                span, j = size * scale, unit[1]
                low = 0 if limit else span
                if k := self.w(j, "later", "afterward", "afterwards", "after that", "thereafter"):
                    yield done(low, span, name, k)
                elif self.text(i) == "within" and name == "day":  # "was followed by a cash withdrawal within three days"
                    yield done(0, span, name, j)
                if k := self.w(j, "after"):
                    for anchor, m in self._event(k):
                        yield done(low, span, name, m, anchor)
                if limit and (k := self.w(j, "of")):
                    for anchor, m in self._event(k):
                        yield done(-span, span, name, m, anchor)
                if (k := self.w(j, "earlier", "before that", "prior", "previously")) and name == "day":
                    yield done(-span, -low, name, k)
                if k := self.w(j, "before", "earlier than"):
                    for anchor, m in self._event(k):
                        yield done(-span, -low, name, m, anchor)

    def _event(self, i: int) -> Iterator[tuple[Any, int]]:
        """What a relative date counts from: a set of transactions, or a whole clause."""
        if (j := self.w(i, *_ING_FORMS)) and self.home_known:
            doing, method = _ING_FORMS[self.text(i)]
            home = Name(HOME, "the account")
            side = Cond("way", doing in ("in", "deposit"), self.at(i), self.to(j))
            who = (side, *((Cond("method", frozenset({method}), self.at(i), self.to(j)),) if method else ()))
            for claim, k in self._objects(j, who, (), Bits(), self.at(i)):
                yield replace(claim, actor=home), k
        for claim, j in self.clause(i, (), nested=True):
            yield claim, j
        for group, j in self.group(i, ()):
            yield group, j
        for sets, j in self._sets(i):
            if len(sets) > 1:
                yield sets, j

    def _clock(self, i: int) -> _Found:
        def minute(k: int) -> int | None:
            fact = self.t[k].fact if self.kind(k) == "T" else None
            return fact.minute if fact is not None else None

        def zone(k: int) -> str:
            fact = self.t[k].fact
            word = fact.word if fact is not None else ""
            return word if word in ("", "UTC") else word[0] + "T"  # EST, EDT and ET: one name

        start = self.at(i)
        if (j := self.w(i, "between", "from")) and (low := minute(j)) is not None and (k := self.w(j + 1, "and", "to")) and (high := minute(k)) is not None and self.t[k].fact is not None:
            yield Bits((Cond("time", (low, high, zone(k)), start, self.to(k + 1)),)), k + 1
        for words, side in _each(((("at", "at about", "at approximately", "at around"), "at"), (("before", "prior to", "by"), "before"), (("after",), "after"))):
            if (j := self.p(i, words)) and (moment := minute(j)) is not None:
                low, high = {"at": (moment, moment), "before": (0, moment - 1), "after": (moment + 1, _DAY_MINUTES)}[side]
                yield Bits((Cond("time", (low, high, zone(j)), start, self.to(j + 1)),)), j + 1

    def _part_of_day(self, i: int) -> _Found:
        """ "on the morning of March 15", "in the evening", "that afternoon"."""
        for part in ("morning", "afternoon", "evening", "night"):
            if j := self.w(i, f"on the {part} of", f"the {part} of", f"in the {part} of", f"during the {part} of", f"late on the {part} of", f"early on the {part} of"):
                if self.kind(j) == "D" and (cond := self._day_cond(j)) is not None:
                    yield Bits((cond, Cond("part_of_day", part, self.at(i), self.to(j)))), j + 1
            if j := self.w(i, f"in the {part}", f"at {part}", f"during the {part}", f"in the {part} hours"):
                yield Bits((Cond("part_of_day", part, self.at(i), self.to(j)),)), j
            if j := self.w(i, f"that {part}", f"the same {part}", f"that same {part}", f"later that {part}"):
                yield Bits((Cond("part_of_day", part, self.at(i), self.to(j)), Cond("rel", Rel(0, 0, "day"), self.at(i), self.to(j)))), j

    def _says_which_days(self, i: int) -> bool:
        """After "the ten days": whether dates follow that say which ten."""
        return self.kind(i) in ("D", "P") or self.w(i, *_WHICH_DAYS) != 0

    def _spread(self, i: int) -> _Found:
        """ "within a two-week period", "on three consecutive days", "over a period of six weeks"."""
        start = self.at(i)
        if j := self.w(i, "within", "over", "in", "during", "across", "over a period of", "within a period of", "over the span of", "in a span of", "over the course of", "within the span of", "over a span of", "in a period of", "during a period of"):
            most = self.w(j, "less than", "under", "fewer than", "no more than", "not more than", "just under", "a little under")
            j = self.p(most or j, _ABOUT) or most or j
            if (halves := self.number(j)) and (k := self.w(halves[1], "and a half")) and (m := self.w(k, "weeks", "months", "days", "hours")):
                yield Bits(measures=(Measure("spread", (Decimal(halves[0]) + Decimal("0.5"), self.text(m - 1).rstrip("s"), bool(most)), start, self.to(m)),)), m
            named = self.w(j, "the", "this")  # "over the 13-week period"; but "the ten days from June 3 through June 12" says which ten
            j = named or self.w(j, "a", "an", "just", "a single") or j
            found = (1, j) if self.text(j - 1) in ("a", "an") and self.text(j) in ("day", "week", "month", "hour") else self.number(j)
            limit = self.text(i) in ("within", "in", "during") or bool(most)
            if found is None and "-" in self.text(j):  # "two-week"
                head, _, tail = self.text(j).partition("-")
                small = {"two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "ten": 10, "one": 1}.get(head) or (int(head) if head.isdigit() else None)
                if small and tail in ("day", "week", "month", "hour"):
                    k = self.w(j + 1, "period", "span", "window", "stretch") or j + 1
                    if not (named and self._says_which_days(k)):
                        yield Bits(measures=(Measure("spread", (small, tail, True), start, self.to(k)),)), k
            if found is not None:
                k = self.w(found[1], "-") or found[1]
                for unit in ("minute", "hour", "day", "week", "month"):
                    if m := self.w(k, unit + "s", unit):
                        m = self.w(m, "period", "span", "window") or m
                        if not (named and self._says_which_days(m)):
                            yield Bits(measures=(Measure("spread", (found[0], unit, limit), start, self.to(m)),)), m
        if (apart := self.number(i)) and (unit_at := self.w(apart[1], "minutes", "minute", "hours", "hour", "days", "day")) and (m := self.w(unit_at, "apart")):
            yield Bits(measures=(Measure("apart", (apart[0], self.text(unit_at - 1).rstrip("s")), start, self.to(m)),)), m
        j = self.w(i, "on", "over") or i
        found = self.number(j)
        k = found[1] if found is not None else j
        kind = "consecutive" if (m := self.w(k, "consecutive", "straight", "successive")) else ""
        k = m or self.w(k, "different", "separate", "distinct") or k
        business = self.w(k, "business", "banking")
        k = business or k
        if (m := self.w(k, "days", "dates", "occasions")) and (found is not None or kind) and not (j == i and self.w(m, "after", "before", "later", "earlier", "following", "prior")):  # "four days after" is a distance
            yield Bits(measures=(Measure("days", (found[0] if found else None, kind, bool(business)), start, self.to(m)),)), m
            if found is not None and not kind and self.text(m - 1) == "occasions":
                yield Bits(measures=(Measure("count", found[0], start, self.to(m)),)), m

    # ── who and where ──

    @_remembered
    def party(self, i: int) -> Iterator[tuple[Name, int]]:
        """A name on file, or whoever holds the account."""
        token = self.t[i] if i < self.n else None
        if (k := self.w(i, "subject", "subject entity", "entity", "subject account", "customer", "the subject", "the entity", "account")) and self.kind(k) == "N":
            i, token = k, self.t[k]
        if token is not None and token.kind == "N" and token.name is not None and not token.name.place and not token.name.key.startswith("tx:"):
            j = i + 1
            if (k := self.w(j, "(")) and self.kind(k) == "N" and (same := self.t[k].name) is not None and same.key == token.name.key and self.text(k + 1) == ")":
                j = k + 2  # "Apex Trading LLC (ENT-1)"
            digits = re.search(r"(\d{4,})\D*$", token.name.label)
            if self.kind(j) == "A" and digits and (written := self.t[j].fact) is not None and re.sub(r"\D", "", written.word).endswith(digits.group(1)[-4:]):
                j += 1  # "Ridgeview Savings account x4471"
            if token.name.key == HOME:
                j = self.w(j, "'s account", "'s checking account") or j
            elif k := self.w(j, "account", "accounts", "'s account"):
                yield token.name, k
            yield token.name, j
        numbered = self.p(i, _THE) or self.w(i, "a", "an") or i
        kind_at = numbered
        numbered = self.w(numbered, "bank", "external", "linked", "savings", "checking", "external bank", "linked bank", "separate", "another", "separate savings") or numbered
        if self.kind(numbered) == "A" and (held := self.t[numbered].name) is not None:
            said = {"savings", "checking"} & set(self.words(kind_at, numbered).split())
            if not said or any(self.printed((word, held.label)) for word in said) or said & set(name_words(held.label)):
                yield held, numbered + 1
        if self.home_known and (j := self.w(i, "the", "this", "his", "her", "their", "its", "our")):
            k = j
            while self.text(k) in self.account_words:
                k += 1
            if k > j and (m := self.w(k, "account")):
                yield Name(HOME, "the account"), self._account_tail(m)
            if self.kind(j) == "N" and (whose := self.t[j].name) is not None and whose.key == HOME and (m := self.w(j + 1, "account", "accounts")):
                yield Name(HOME, "the account"), self._account_tail(m)  # "the Valecamp account"
        if (j := self.w(i, "savings", "the savings account", "a savings account", "savings account", "the linked savings account", "a linked savings account", "the customer's savings account", "the customer's savings", "his savings account", "her savings account", "their savings account", "his savings",
                        "her savings", "their savings", "the subject's savings account", "the account holder's savings account", "the member's savings account")) and "savings" in self.memo_words and self.kind(j) != "A":
            yield Name("memo:savings", "Savings"), j
        if self.home_known:
            if j := self.p(i, _HOME):
                if self.text(j) != "'s":
                    yield Name(HOME, "the account"), self._account_tail(j)
                if (k := self.w(j, "of", "belonging to", "held by", "in the name of")) and self.kind(k) == "N" and (whose := self.t[k].name) is not None and whose.key == HOME:
                    yield whose, k + 1  # "the account of Calder Creek Auto Detailing LLC"
            if self.pronoun_safe and (j := self.p(i, _SOMEONE)):
                yield Name(HOME, "the account"), j

    def _account_tail(self, j: int) -> int:
        """Step over the number in "the account #1234567", if it is the number on file."""
        k = self.w(j, ",", "(") or j
        if self.kind(k) == "A" and (held := self.t[k].name) is not None and held.key == HOME:
            return (self.w(k + 1, ")", ",") or k + 1) if k > j else k + 1
        return j

    def _party_list(self, i: int) -> Iterator[tuple[tuple[Name, ...], int]]:
        found: list[Name] = []
        j = i
        while True:
            one = next(self.party(j), None)
            if one is None:
                return
            found.append(one[0])
            if len(found) > 1:
                yield tuple(found), one[1]
            k = self.w(one[1], ", and", ",", "and", "or")
            if not k:
                return
            j = k

    @_remembered
    def who(self, i: int) -> _Found:
        start = self.at(i)
        if (j := self.w(i, "(")) and self.kind(j) == "N" and (event := self.t[j].name) is not None and event.key.startswith("tx:") and self.text(j + 1) == ")":
            yield Bits((Cond("party", event, start, self.to(j + 2)),)), j + 2
        if j := self.w(i, ", account holder", ", account name", ", held by", ", held in the name of", ", in the name of", ", beneficiary", ", for the benefit of", ", with beneficiary"):
            opened = self.w(j, '"', "'") or j  # ", account holder 'ABC Enterprises Ltd.'"
            for name, k in self.party(opened):
                closed = self.w(self.w(k, ".") or k, '"', "'") if opened > j else k
                if closed and name.key != HOME:
                    yield Bits((Cond("party", name, start, self.to(closed)),)), closed
        if j := self.w(i, "to offshore accounts", "to foreign accounts", "to overseas accounts", "to accounts abroad", "to offshore bank accounts", "to foreign bank accounts", "to accounts overseas"):
            yield Bits((Cond("cross", True, start, self.to(j)),)), j
        for words, role in _each(((("to", "into", "on to", "over to", "to the benefit of", "in favor of", "payable to", "made payable to", "made out to", "written to", "issued to"), "to"), (("from", "out of"), "from"), (("by",), "by"))):
            if j := self.p(i, words):
                for several, k in self._party_list(j):
                    yield Bits((Cond("one_of", tuple((Cond(role, n, start, self.to(k)),) for n in several), start, self.to(k)),)), k
                if role != "by" and (m := self.w(j, "one", "a single", "the same", "one single", "just one", "only one")) and (q := self.p(m, _PERSON)):
                    whom = next(((n, r) for n, r in self.party(self.w(q, ",", "( ", ", namely") or q)), None) if self.w(q, ",", ", namely") else None
                    called = self._party_noun(m, q, role)
                    yield Bits(called, (Measure("parties", (1, role, ()), start, self.to(q)),)), q
                    if whom is not None:
                        yield Bits(called, (Measure("parties", (1, role, (whom[0],)), start, self.to(whom[1])),)), whom[1]  # one, and it is that one: a second would make it false
                if role != "by" and (m := self.w(j, "a different", "another")) and (q := self.p(m, _PERSON)):  # "each went to a different company"
                    yield Bits(self._party_noun(m, q, role), (Measure("parties", (0, "different", ()), start, self.to(q)),)), q
                for name, k in self.party(j):
                    yield Bits((Cond(role, name, start, self.to(k)),)), k
                    if self.text(k) in ("payroll", "salary", "rent") and self.text(k) in self.memo_words:  # "from Lumera Dental payroll"
                        yield Bits((Cond(role, name, start, self.to(k)), Cond("words", (self.text(k),), self.at(k), self.to(k + 1)))), k + 1
                    if self.kind(k) == "Q" and self.text(k) in self.memo_words:  # "Noodle House 88"
                        yield Bits((Cond(role, name, start, self.to(k + 1)),)), k + 1
                    if (m := self.w(k, ",")) and role in ("to", "from"):
                        for bits, n in self._country(m, role):
                            if q := self.w(n, ","):
                                yield Bits((Cond(role, name, start, self.to(k)),)) + bits, q
        if j := self.w(i, "at", "in", "at the", "through", "via", "inside", "at a", "through the", "from", "from the", "at its", "at our", "at his", "in the", "into the", "into", "to the", "with"):
            token = self.t[j] if j < self.n else None
            if token is not None and token.kind == "N" and token.name is not None:
                k = self.p(j + 1, _PLACE_NOUNS) or j + 1
                called = self._place_noun(j + 1, k)
                if (q := self.w(k, ", branch", "( branch", "branch")) and (coded := self.number(q)):
                    k = self.w(coded[1], ",", ")") or coded[1]
                if token.name.place or (not token.name.key.startswith("tx:") and token.name.key != HOME and (self.text(i) in ("at", "with") or (self.text(i) == "in" and token.name.key.startswith("memo:")))):
                    role = "at" if not token.name.key.startswith("bank:") else "from" if "from" in self.words(max(0, i - 4), i).split() else "to"  # money arrives at a bank, unless it is "from an account at" one
                    yield Bits((Cond(role, token.name, start, self.to(k)), *called)), k
                    if self.kind(k) == "Q" and self.text(k) in self.memo_words:
                        yield Bits((Cond("at", token.name, start, self.to(k + 1)), *called)), k + 1
        if j := self.p(i, _AT_A_BRANCH):
            yield Bits((Cond("at_branch", True, start, self.to(j)),)), j
        if j := self.p(i, _TO_A_BANK):
            yield Bits((Cond("to_a_bank", True, start, self.to(j)),)), j
        if j := self.p(i, _IN_THE_APP):
            yield Bits((Cond("in_an_app", True, start, self.to(j)),)), j
        if j := self.p(i, _AT_AN_ATM):
            yield Bits((Cond("method", frozenset({"atm_withdrawal"}), start, self.to(j)),)), j
        if j := self.w(i, "at", "at the", "in the", "in"):
            spots: list[tuple[Cond, ...]] = []
            k = j
            while self.kind(k) == "N" and (spot := self.t[k].name) is not None and spot.place:
                q = self.p(k + 1, _PLACE_NOUNS + _PLACES) or k + 1
                called = self._place_noun(k + 1, q)
                spots.append((Cond("at", spot, self.at(k), self.to(k + 1)),))
                k = q
                if len(spots) > 1:
                    if paired := self.w(k, ", respectively", "respectively"):
                        yield Bits(called, lists=(Items(tuple(spots), self.at(j), self.to(k)),)), paired
                    else:
                        yield Bits((*called, Cond("one_of", tuple(spots), self.at(j), self.to(k))), (Measure("covers", tuple(spots), self.at(j), self.to(k)),)), k
                q = self.w(k, ", and", ",", "and", "and the", "and at")
                if not q:
                    break
                k = q
        if (j := self.w(i, "at", "across", "in", "between", "through")) and (k := self.w(j, "separate", "different", "various", "multiple", "several", "several different", "more than one")):
            if m := self.p(k, _PLACES + ("branch",)):
                yield Bits(self._place_noun(k, m), (Measure("places", (2, "different" if self.words(j, k) in ("separate", "different") else "at least", ()), start, self.to(m)),)), m
        if (j := self.p(i, ("from", "to"))) and (k := self.w(j, "the various", "various", "several", "multiple", "numerous", "these", "different", "several different", "a number of", "many")) and (m := self.p(k, _PEOPLE + _FIRMS)):
            yield Bits(self._party_noun(k, m, self.text(i)), (Measure("parties", (2, "different" if self.words(j, k) == "different" else "at least", ()), start, self.to(m)),)), m
        yield from self._country(i, "")
        for words, side, people in _each(((("from",), "from", True), (("to",), "to", True), (("at", "across", "in", "through", "from", "among", "into", "between", "over", "to"), "at", False))):
            if j := self.p(i, words):
                j = self.w(j, "a total of") or j
                if (found := self.number(j)) is not None:
                    k = self.w(found[1], "different", "separate", "distinct", "other", "unrelated") or found[1]
                    if self.text(k - 1) in ("other", "unrelated"):
                        continue
                    noun = self.p(k, _PEOPLE + _FIRMS) if people else self.p(k, _PLACES)
                    if noun:
                        called = self._party_noun(k, noun, side) if people else self._place_noun(k, noun)
                        role = "parties" if people else "places"
                        listed, m = self._names_after(noun, place=not people)
                        yield Bits(called, (Measure(role, (found[0], side, listed), start, self.to(m)),)), m
                        if m != noun:
                            yield Bits(called, (Measure(role, (found[0], side, ()), start, self.to(noun)),)), noun

    def _names_after(self, i: int, *, place: bool) -> tuple[tuple[Name, ...], int]:
        """ ": Elmwood, Riverside and Downtown"."""
        j = self.w(i, ":", ",", "(", ", namely", "- ")
        names: list[Name] = []
        end = i
        while j and j < self.n:
            j = self.w(j, "the") or j
            token = self.t[j]
            if token.kind != "N" or token.name is None or token.name.place != place:
                break
            names.append(token.name)
            j = (self.p(j + 1, _PLACE_NOUNS + _PLACES) or j + 1) if place else j + 1
            end = j
            j = self.w(j, ", and", ",", "and", ")")
        if end > i and self.text(end) == ")":
            end += 1
        return (tuple(names), end) if len(names) > 1 else ((), i)

    def _country(self, i: int, side: str) -> _Found:
        """ "to beneficiaries in Hong Kong and the UAE", "in Uruguay", "outside the United States", "from Germany"."""
        start = self.at(i)
        j = i
        called: tuple[Cond, ...] = ()
        if k := self.w(j, "to", "from"):
            side, j = self.text(i), k
        if m := self.p(j, _SOMEWHERE):
            called, j = self._party_noun(j, m, side), m
        if m := self.w(i, "abroad", "overseas", "to other countries", "out of the country"):
            yield Bits((Cond("cross", True, start, self.to(m)),)), m
        out = self.p(j, _OUTSIDE)
        inside = self.p(j, _IN_COUNTRY)
        k = out or inside or (j if j != i and self.kind(j) == "C" else 0)
        codes: list[str] = []
        end = k
        while k and self.kind(k) == "C":
            fact = self.t[k].fact
            assert fact is not None
            codes.append(fact.word)
            end = k + 1
            k = self.w(end, ", and", ", or", ",", "and", "or")
        if codes:
            yield Bits((*called, Cond("country", (tuple(codes), side, bool(out)), start, self.to(end)))), end

    # ── how, and for how much ──

    @_remembered
    def how(self, i: int) -> _Found:
        start = self.at(i)
        if j := self.p(i, _CASH_MEDIUM):
            yield Bits((Cond("method", CASH_KINDS, start, self.to(j)),)), j
        if j := self.p(i, _BY):
            for words, kinds in _METHOD_NAMES:
                if k := self.p(j, words):
                    yield Bits((Cond("method", kinds, start, self.to(k)),)), k
            for cond, k in self._own_words(j):
                yield Bits((replace(cond, start=start),)), k
            several: list[tuple[Cond, ...]] = []
            k = j
            while True:
                one = max(((Cond("method", kinds, self.at(k), self.to(m)), m) for words, kinds in (*_METHOD_NAMES, (("zelle", "zelle transfer", "zelle payment", "venmo", "cash app", "p2p payment"), frozenset({"p2p"})), (("cash withdrawal", "cash withdrawals", "cash deposit", "cash deposits"), CASH_KINDS))
                           if (m := self.p(k, words))), key=lambda x: x[1], default=None)
                if one is None:
                    break
                several.append((one[0],))
                if len(several) > 1:
                    yield Bits((Cond("one_of", tuple(several), start, self.to(one[1])),)), one[1]
                k = self.w(one[1], ", and", "and", ", or", "or", ",")
                if not k:
                    break
            if self.kind(j) == "K" and (fact := self.t[j].fact) is not None:
                yield Bits((Cond("check", str(int(fact.word)), start, self.to(j + 1)),)), j + 1
        if (j := self.w(i, "in", "for", "as", "under")) and self.kind(j) == "w":
            for cond, k in self._own_words(j):
                yield Bits((replace(cond, start=start),)), k
        if i and self.kind(i - 1) == "M" and (j := self.w(i, "cash")):
            yield Bits((Cond("method", CASH_KINDS, start, self.to(j)),)), j
        for words, code in _each(((("in u.s. dollars", "in us dollars", "in dollars", "in usd"), "USD"), (("in euros", "in euro", "in eur"), "EUR"))):
            if j := self.p(i, words):
                yield Bits((Cond("currency", code, start, self.to(j)),)), j

    @_remembered
    def worth(self, i: int, *, plural: bool = True, apart: bool = False) -> _Found:
        """Amounts and what they stand for. `apart`: set off by a comma, so it describes and does not select."""
        start = self.at(i)
        if (j := self.p(i, _TOTALING)) and (plural or "together" not in self.words(i, j)):
            for value, k in self.value(j):
                k2 = self.p(k, _IN_ALL) or k
                yield Bits(measures=(Measure("total", value, start, self.to(k2)),)), k2
        j = self.w(i, "or", "for", "a", "some") or i
        for value, k in self.value(j):
            if m := self.p(k, _IN_ALL):
                yield Bits(measures=(Measure("total", value, start, self.to(m)),)), m
        if j := self.p(i, _AVERAGING):
            for value, k in self.value(j):
                k = self.p(k, _PER_ONE) or k
                yield Bits(measures=(Measure("average", value, start, self.to(k)),)), k
        for words, role in _each(((_RANGING, "range"), (_BETWEEN, "within"), (_BRACKET, "bracket"))):
            if j := self.p(i, words):
                for low, k in self.value(j):
                    if m := self.w(k, "to", "and", "through", "up to"):
                        for high, q in self.value(m):
                            yield Bits(measures=(Measure(role, (low, high), start, self.to(q)),)), q
        for pick, words in _each((("largest", _LARGEST), ("smallest", _SMALLEST), ("first", _FIRST), ("last", _LAST))):
            j = self.w(i, "with the", "the")
            words = {"largest": (*words, "larger", "bigger"), "smallest": (*words, "smaller"), "first": (*words, "earlier"), "last": (*words, "later")}[pick]
            if j and (k := self.p(j, words)) and (m := self.w(k, "being", "of which was", "of which being", "one being", "of them being", "of them was", "was", "of these being")):
                for conds, q in self.item(m):
                    yield Bits(measures=(Measure("extreme", (pick, conds), start, self.to(q)),)), q
        if (j := self.w(i, "in", "across", "over")) and (counted := self.number(j)):
            k = self.p(counted[1], _APART) or counted[1]
            how_many = Measure("count", counted[0], start, self.to(counted[1]))
            if m := self.p(k, _PIECES):
                yield Bits(measures=(replace(how_many, end=self.to(m)),)), m
            else:
                for conds, meanings, _, _, where, m in self.nominal(k, ()):
                    yield Bits(measures=(how_many, Measure("kind", (conds, meanings), *where))), m
        if j := self.w(i, "on separate dates", "on separate days", "on different days", "on different dates", "each on a different day", "each on a separate day", "all on different days"):
            yield Bits(measures=(Measure("days_differ", None, start, self.to(j)),)), j
        if j := self.w(i, "on the same day", "the same day", "on a single day", "in a single day", "on one day", "in one day", "within a single day", "within the same day", "all on the same day", "all on one day", "both on the same day", "in one day alone"):
            yield Bits(measures=(Measure("one_day", None, start, self.to(j)),)), j
        if (j := self.w(i, "on each of")) and (told := self.number(self.w(j, "the") or j)) and (k := self.w(told[1], "days", "dates", "occasions", "consecutive days", "different days", "separate days", "separate dates", "different dates")):
            spread = Measure("days", (told[0], "consecutive" if "consecutive" in self.words(told[1], k) else "", False), start, self.to(k))
            yield Bits(measures=(spread, Measure("count", told[0], start, self.to(k)))), k
            for days, m in self.days(self.w(k, ":", ",", "( ", "(", ", namely") or k):
                dated = [self._day_cond(self.t.index(d)) for d in days]
                if all(c is not None for c in dated):
                    yield Bits(measures=(spread,), lists=(Items(tuple((c,) for c in dated if c is not None), self.at(k), self.to(m), True),)), self.w(m, ")") or m
        if apart or self.w(i, "more than"):
            for words, role in _each(((("any other branch", "any other location", "any of the other branches", "either of the other branches", "either of the other two branches", "any of the other locations", "either of the other two locations", "any other office",
                                         "either of the others", "any of the others", "every other branch", "all other branches"), "at"),
                                       (("any other sender", "any other individual sender", "any of the other senders", "every other sender", "any other person", "any other individual", "any other source", "anyone else", "any other remitter", "any other originator", "any other party"), "from"),
                                       (("any other recipient", "any other beneficiary", "any of the other recipients", "every other recipient", "any other payee", "any other counterparty", "any other vendor"), "to"))):
                if (j := self.w(i, "more than", "the most of", "higher than", "greater than", "than")) and (k := self.p(j, words)):
                    yield Bits(measures=(Measure("leads", role, start, self.to(k)),)), k
            if j := self.w(i, "the most of any branch", "the most of any location"):
                yield Bits(measures=(Measure("leads", "at", start, self.to(j)),)), j
            if j := self.w(i, "the most of any sender", "the most of any individual sender"):
                yield Bits(measures=(Measure("leads", "from", start, self.to(j)),)), j
            if j := self.w(i, "the most of any recipient", "the most of any beneficiary"):
                yield Bits(measures=(Measure("leads", "to", start, self.to(j)),)), j
        if apart and (j := self.w(i, "each one larger than the one before", "each larger than the last", "each larger than the one before", "each one larger than the last")):
            yield Bits(measures=(Measure("trend", True, start, self.to(j)),)), j
        if apart and (j := self.w(i, "each one smaller than the one before", "each smaller than the last", "each smaller than the one before", "each one smaller than the last")):
            yield Bits(measures=(Measure("trend", False, start, self.to(j)),)), j
        if apart and (j := self.w(i, "including")):
            parts: list[Group] = []
            k = j
            while (part := max(((g, q) for g, q in (*self.mass(k), *self.group(k, ())) if not g.bits.measures and not g.bits.lists and (self.text(q) in (",", "and") or self.is_end(q))), key=lambda x: x[1], default=None)) is not None:
                parts.append(part[0])
                if self.text(part[1]) == "," or self.is_end(part[1]):
                    yield Bits(measures=(Measure("includes", tuple(parts), start, self.to(part[1])),)), part[1]
                k = self.w(part[1], "and", ", and", ",")
                if not k:
                    break
        if (j := self.w(i, "of which there were", "of which there are")) and (told := self.number(j)):
            yield Bits(measures=(Measure("count", told[0], start, self.to(told[1])),)), told[1]
        if apart and (counted := self.number(i)) and (j := self.w(counted[1], "in number", "in all", "in total")):
            yield Bits(measures=(Measure("count", counted[0], start, self.to(j)),)), j
        if j := self.p(i, _EACH_FOR):
            for value, k in self.value(j):
                k = self.p(k, _EACH) or k
                yield Bits(measures=(Measure("each", value, start, self.to(k)),)), k
            if apart:
                for bits, k in (*self.how(j), *self.participle(j), *self.who(j), *self.when(j)):
                    if bits.conds and not bits.measures and not bits.lists and not any(c.kind in ("rel", "order") for c in bits.conds):
                        yield Bits(measures=tuple(Measure("every", c, start, self.to(k)) for c in bits.conds)), k
        if (found_number := self.number(i)) and (j := self.w(found_number[1], "times", "separate times", "different times")):
            yield Bits(measures=(Measure("count", found_number[0], start, self.to(j)),)), j
        if (j := self.w(i, "with a range of", "with a range from", "with amounts from", "with individual amounts from", "with amounts ranging from", "with individual amounts ranging from", "with individual deposits ranging from", "with individual amounts between", "with amounts between")) and plural:
            for low, k in self.value(j):
                for high, m in self.value(self.w(k, "to", "through", "and") or self.n):
                    yield Bits(measures=(Measure("range", (low, high), start, self.to(m)),)), m
        for times, size in _TIMES:
            if j := self.p(i, times):
                yield Bits(measures=(Measure("count", size, start, self.to(j)),)), j
        if apart:
            for value, k in self.value(i):
                if not value.bound and (self.text(k) in (",", ")") or self.is_end(k)):
                    yield Bits(measures=(Measure("total" if plural else "each", value, start, self.to(k)),)), k
        if j := self.p(i, _SAME_AMOUNT):
            yield Bits(measures=(Measure("same_amount", None, start, self.to(j)),)), j
        if j := self.p(i, _FOR_AMOUNT):
            for value, k in self.value(j):
                if m := self.p(k, _EACH):
                    yield Bits((Cond("amount", value, start, self.to(m)),)), m
                    continue
                yield Bits((Cond("amount", value, start, self.to(k)),)), k
                if plural and not value.bound:
                    yield Bits(measures=(Measure("total", value, start, self.to(k)),)), k
            for entries, k in self.items(j):
                if all(any(c.kind in ("amount", "same_as_before") for c in entry) for entry in entries) and any(len(entry) > 1 for entry in entries):
                    yield Bits(lists=(Items(entries, self.at(j), self.to(k)),)), k
            for found, k in self.values(j):
                m = self.w(k, ", respectively", "respectively") or k
                yield Bits(lists=(Items(tuple((Cond("amount", v, v.start, v.end),) for v in found), self.at(j), self.to(k)),)), m

    # ── lists ──

    @_remembered
    def item(self, i: int) -> Iterator[tuple[tuple[Cond, ...], int]]:
        """One entry of a list: "$500 on June 17", "one for $9,700 at Downtown", "06/03 $9,800"."""
        j = self.w(i, "one", "the other", "another", "a second", "a third", "again", "a further", "one of", "the other for") or i
        rank: tuple[Cond, ...] = ()
        if j == i and (k := self.p(i, tuple(_ORDINALS))):
            rank, j = (Cond("nth", _ORDINALS[self.words(i, k)], self.at(i), self.to(k)),), k
        elif j == i and (k := self.w(i, "later", "then", "and then")):
            rank, j = (Cond("nth", 0, self.at(i), self.to(k)),), k  # it comes after the entry before it

        def parts(at: int, have: tuple[Cond, ...], left: int) -> Iterator[tuple[tuple[Cond, ...], int]]:
            kinds = {c.kind for c in have}
            if kinds & {"amount", "day", "check"}:
                yield (*have, *rank), at
            if not left:
                return
            glue = self.w(at, "-", ":", "(", ",") if have else 0
            for start in {at, glue} - {0} if at else {0, *({glue} if glue else ())}:
                if "amount" not in kinds:
                    begin = self.p(start, _FOR_AMOUNT) or start
                    for value, k in self.value(begin):
                        if not value.bound:
                            yield from parts(self._close(start, k, at, glue), (*have, Cond("amount", value, self.at(begin), self.to(k))), left - 1)
                    if k := self.w(start, "the same amount", "the same"):
                        yield from parts(k, (*have, Cond("same_as_before", None, self.at(start), self.to(k))), left - 1)
                if not kinds and self.kind(start) == "K" and (numbered := self.t[start].fact) is not None:
                    yield from parts(start + 1, (Cond("check", str(int(numbered.word)), self.at(start), self.to(start + 1)),), left - 1)
                if not kinds and (k := self.w(start, "number", "check number", "check", "no.", "#")) and self.kind(k) == "Q":
                    fact = self.t[k].fact
                    assert fact is not None
                    yield from parts(k + 1, (Cond("check", str(int(fact.amount)), self.at(start), self.to(k + 1)),), left - 1)
                if "day" not in kinds:
                    begin = self.w(start, "on", "dated", "again on", "posted on", "posted") or start
                    if self.kind(begin) == "D" and (cond := self._day_cond(begin)) is not None:
                        yield from parts(self._close(start, begin + 1, at, glue), (*have, cond), left - 1)
                if have and "words" not in kinds and (noted := self.p(start, _WITH_THE_NOTE)) and (quoted := self._quoted(noted)) is not None:
                    yield from parts(quoted[1], (*have, Cond("words", quoted[0], self.at(start), self.to(quoted[1]))), left - 1)
                if start == at:
                    for source in (self.who, self.how):
                        for bits, k in source(start):
                            if bits.conds and not bits.measures and not any(c.kind in kinds for c in bits.conds):
                                yield from parts(k, (*have, *bits.conds), left - 1)
                    token = self.t[start] if start < self.n else None
                    if have and token is not None and token.kind == "N" and token.name is not None and token.name.place and "at" not in kinds:
                        k = self.p(start + 1, _PLACE_NOUNS) or start + 1
                        yield from parts(k, (*have, Cond("at", token.name, token.start, self.to(k)), *self._place_noun(start + 1, k)), left - 1)
                    if have and (k := self.w(start, "went", "came", "going")):
                        yield from parts(k, have, left - 1)
                    if have and (k := self.w(start, "cash in", "in cash", "cash out", "wired out", "wired in")):
                        shown = {"cash in": (_WAY_IN, CASH_KINDS), "cash out": (_WAY_OUT, CASH_KINDS), "wired out": (_WAY_OUT, frozenset({"wire"})), "wired in": (_WAY_IN, frozenset({"wire"}))}.get(self.text(start) + " " + self.text(start + 1))
                        if shown is not None and not kinds & {"way", "method"}:
                            first, last = self.at(start), self.to(k)
                            yield from parts(k, (*have, replace(shown[0], start=first, end=last), Cond("method", shown[1], first, last)), left - 1)
                    if have and (k := self.w(start, "received", "sent", "wired", "paid", "deposited", "posted", "made", "withdrawn")):
                        way = {"received": True, "deposited": True, "sent": False, "wired": False, "paid": False, "withdrawn": False}.get(self.text(start))
                        by_wire = (Cond("method", frozenset({"wire"}), self.at(start), self.to(k)),) if self.text(start) == "wired" else ()
                        yield from parts(k, (*have, Cond("way", way, self.at(start), self.to(k)), *by_wire) if way is not None else have, left - 1)

        yield from parts(j, (), 6)

    def _close(self, start: int, k: int, at: int, glue: int) -> int:
        """Step over the bracket that closes "($9,800)"."""
        return k + 1 if glue and start == glue and self.text(at) == "(" and self.text(k) == ")" else k

    @_remembered
    def items(self, i: int, *, least: int = 2) -> Iterator[tuple[tuple[tuple[Cond, ...], ...], int]]:
        def more(at: int, have: tuple[tuple[Cond, ...], ...]) -> Iterator[tuple[tuple[tuple[Cond, ...], ...], int]]:
            if len(have) > 80:
                return
            # The longest reading of an entry first; a shorter one only when the rest then fails.
            seen: set[int] = set()
            for conds, j in sorted(self.item(at), key=lambda x: -x[1]):
                if j in seen or j == at:
                    continue
                seen.add(j)
                now = (*have, conds)
                k = self.w(j, ", and again", "; and", ", and", ";", ",", "and again", "and", ", or")
                if k:
                    yield from more(k, now)
                if len(now) >= least:
                    yield now, j
                if len(seen) > 2:
                    return

        yield from more(i, ())

    @_remembered
    def listing(self, i: int) -> _Found:
        start = self.at(i)
        if j := self.w(i, "("):
            for found, k in self.items(j, least=1):
                if self.text(k) == ")":
                    yield Bits(lists=(Items(found, start, self.to(k + 1), True),)), k + 1
        if j := self.w(i, "as follows :", ", as follows :", "as follows", "namely", ", namely", "namely :", ":", "in the following amounts :", "on the following dates :", ", including", "including"):
            complete = "including" not in self.text(j - 1)
            for found, k in self.items(j, least=1):
                yield Bits(lists=(Items(found, self.at(j), self.to(k), complete),)), k
        if j := self.w(i, ",", ", on", "on"):
            for found, k in self.items(j):
                yield Bits(lists=(Items(found, self.at(j), self.to(k)),)), k
        if j := self.w(i, ", namely", "namely", ", specifically", ", that being", ", being"):
            for same, k in self.group(j, ()):
                if same.quant in ("the", "a") and same.conds:
                    yield Bits(measures=(Measure("is", replace(same, quant="the"), start, self.to(k)),)), k
        if (j := self.w(i, ",")) and self.kind(j) in ("M", "D"):  # ", $17,500.00 on March 8,"
            for conds, k in self.item(j):
                if len(conds) > 1 and (self.is_end(k) or self.text(k) == ","):
                    yield Bits(lists=(Items((conds,), self.at(j), self.to(k)),)), k
        if j := self.w(i, "consisting of", ", consisting of"):
            for found, k in self.items(j):
                yield Bits(lists=(Items(found, start, self.to(k), True),)), k
            for parts, k in self._group_list(j, ()):
                if all(self._named_whole(g) for g in parts):
                    yield Bits(measures=(Measure("composed", parts, start, self.to(k)),)), k
        if j := self.w(i, "numbered", ", numbered", "numbers", ", numbers"):
            for named_checks, k in self._checks_by_number(i, j, "the", (), ((),), (self.at(i), self.to(j))):
                if len(named_checks.bits.lists) == 1 and not named_checks.bits.measures and len(named_checks.conds) == 1:
                    yield Bits(lists=(named_checks.bits.lists[0],)), k
        if j := self.p(self.w(i, ",") or i, _WITH_THE_NOTE):
            found_words = self._quoted(j)
            if found_words is not None:
                yield Bits((Cond("words", found_words[0], start, self.to(found_words[1])),)), found_words[1]

    def _split(self, i: int) -> _Found:
        """ "three of them from Halvorsen and one from Ostrel", "with four deposits made at Millbrook and two at Riverside for $9,000 each"."""

        def entry(at: int, noun: tuple[Cond, ...]) -> Iterator[tuple[tuple[int | None, Value | None, tuple[Cond, ...], tuple[Measure, ...]], tuple[Cond, ...], int]]:
            told, amount = self.number(at), None
            if told is None:
                amount = next((v for v in self.value(at) if not v[0].bound), None)
                if amount is None:
                    return
            k = told[1] if told is not None else amount[1] if amount is not None else at
            if told is not None and (which := self.w(k, "of them", "of which were", "of which was", "of which", "of these", "were", "was") or k):
                for word, inflow in (("incoming", True), ("inbound", True), ("outgoing", False), ("outbound", False)):  # "nine of them incoming and ten outgoing"
                    if (m := self.w(which, word)) and not next(self.nominal(which, ()), None):
                        yield (told[0], None, (Cond("way", inflow, self.at(which), self.to(m)),), ()), (), m
                if m := self.w(self.w(k, "of them", "of these", "of which were", "of which", "of those", "were") or k, "for", "of", "at"):  # "two of them for $950 and one for $1,100"
                    for value, q in self.value(m):
                        yield (told[0], None, (Cond("amount", value, self.at(m), self.to(q)),), ()), (), q
            for conds, meanings, _, _, _, m in (*(self.nominal(k, ()) if told is not None else ()), ((), ((),), True, "", (0, 0), self.w(k, "of them", "of these", "of which", "of those", "in cash", "of it", "of that") or k)):
                named = (*conds, *meanings[0]) or noun
                for bits, q in (*((b, x) for b, x in self.participle(m) if b.conds), *((b, x) for source in (self.who, self.how, self.when) for b, x in source(m))):
                    if not bits.conds or bits.measures or bits.lists:
                        continue
                    count = told[0] if told is not None else None
                    yield (count, amount[0] if amount is not None else None, (*named, *bits.conds), ()), named, q
                    for more, r in self.worth(q, plural=told is None or told[0] > 1):
                        sized = tuple(replace(m2, role="each") if m2.role == "total" and count == 1 else m2 for m2 in more.measures) + tuple(Measure("each", c.value, c.start, c.end) for c in more.conds if c.kind == "amount")
                        if sized and not more.lists and all(m2.role in ("each", "total", "range", "average") for m2 in sized) and all(c.kind == "amount" for c in more.conds):
                            yield (count, amount[0] if amount is not None else None, (*named, *bits.conds), sized), named, r

        def more_entries(at: int, have: tuple[Any, ...], noun: tuple[Cond, ...]) -> _Found:
            for found, named, q in entry(at, noun):
                now = (*have, found)
                if len(now) > 1 or {"them", "which", "these", "those"} & set(self.words(at, q).split()):
                    yield Bits(measures=(Measure("split", now, self.at(i), self.to(q)),)), q
                if len(now) < 8 and (k := self.w(q, ", and", "and", ",", "; and", ";", "while", ", while")):
                    yield from more_entries(k, now, named)

        yield from more_entries(self.w(i, "with", "including", "split", "namely", "of which") or i, (), ())

    def _named_whole(self, group: Group) -> bool:
        """Whether a set can stand as one part of a whole: "five check deposits", "one incoming wire", "the wires"."""
        return group.quant in ("count", "a", "bare", "the", "every") and not group.pick and not group.bound

    def _quoted(self, i: int) -> tuple[tuple[str, ...], int] | None:
        """The words of a note on file, with or without quotation marks."""
        opened = self.w(i, '"')
        first = k = opened or i
        while self.kind(k) in ("w", "Q", "N") and all(x in self.memo_words for x in name_words(self.text(k))):
            k += 1
        if opened and k > first and self.text(k) != '"':
            while k < self.n and self.kind(k) in ("w", "Q", "N"):  # words in quotation marks that no row prints
                k += 1
        if k == first or (opened and self.text(k) != '"'):
            return None
        return tuple(x for t in self.t[first:k] for x in name_words(t.text)), k + 1 if opened else k

    # ── runs of modifiers ──

    @_remembered
    def adjunct(self, i: int, *, plural: bool = True, apart: bool = False) -> _Found:
        yield from self.when(i)
        yield from self.who(i)
        yield from self.how(i)
        yield from self.worth(i, plural=plural, apart=apart)
        if apart or self.text(i) in (":", "(", "with"):
            closed = self.text(i) == "("
            for bits, j in self._split(i + 1 if self.text(i) in (":", "(") else i):
                if not closed or self.text(j) == ")":
                    yield bits, j + closed
        if apart and self.text(i) in ("a", "an", "the", "its", "their", "his", "her"):
            for same, j in self.group(i, ()):
                if (same.quant == "a" and same.conds or same.pick) and (self.text(j) == "," or self.is_end(j)):
                    yield Bits(measures=(Measure("is", replace(same, quant="the"), start_of(self.t, i), self.to(j)),)), j
        if (j := self.w(i, "with reference number", "with reference", "under reference number", "under reference", "bearing reference", "reference number", "reference", "with the reference", "ref", "with ref", "with confirmation number")) and self.kind(self.w(j, "#", ":") or j) in ("w", "Q", "A", "K"):
            j = self.w(j, "#", ":") or j
            if any(ch.isdigit() for ch in self.text(j)):
                yield Bits((Cond("printed", self.text(j), self.at(i), self.to(j + 1)),)), j + 1
        if j := self.p(i, _MANNER):
            yield Bits(), j
        if j := self.w(i, "on average"):
            yield Bits(average=True), j

    @_remembered
    def adjuncts(self, i: int, *, plural: bool = True, left: int = 7, participles: bool = True) -> _Found:
        """Any number of modifiers, in any order, with or without commas."""
        if left:
            comma = self.w(i, ",", ", or")
            for start in (i, comma) if comma else (i,):
                for bits, j in self.adjunct(start, plural=plural, apart=bool(comma) and start == comma):
                    for more, k in self.adjuncts(j, plural=plural, left=left - 1, participles=participles):
                        yield bits + more, k
                if participles:
                    for bits, j in self.participle(start):
                        for more, k in self.adjuncts(j, plural=plural, left=left - 1, participles=participles):
                            yield bits + more, k
            for bits, j in self.listing(i):
                closing = self.w(j, ",") if self.text(i) == "," else 0
                for start in (j, closing) if closing else (j,):
                    for more, k in self.adjuncts(start, plural=plural, left=left - 1, participles=participles):
                        yield bits + more, k
        yield Bits(), i

    @_remembered
    def participle(self, i: int) -> _Found:
        """ "sent to Offshore", "received from Germany", "that were not cash", "credited to the account"."""
        j = self.w(i, "that", "which", "who") or i
        be = self.p(j, _BE) if j != i else 0
        k = be or j
        if be and (m := self.w(k, "not", "not in", "not made in")) and (q := self.w(m, "cash", "in cash")):
            yield Bits((Cond("not", Cond("method", CASH_KINDS), self.at(i), self.to(q)),)), q
        if be and (q := self.w(k, "cash", "in cash", "made in cash")):
            yield Bits((Cond("method", CASH_KINDS, self.at(i), self.to(q)),)), q
        # "The only wire that did not go to Corvane", "the only credit that was not a cash deposit", "the wires not sent to Corvane"
        if (m := self.w(j, "did not", "was not", "were not", "had not") if j != i else self.w(i, "not")):
            if (q := self.w(m, "go to", "sent to", "paid to", "wired to", "going to", "made to", "come from", "received from", "sent by", "from", "to", "arrive from")):
                whence = "from" if self.text(q - 1) in ("from", "by") else "to"
                for name, r in self.party(q):
                    yield Bits((Cond("none_of", (Cond(whence, name, self.at(q), self.to(r)),), self.at(i), self.to(r)),)), r
            elif (q := self.w(m, "arrive by", "come by", "made by", "sent by", "come in by", "arrive in", "made in", "in", "by")) and (r := self.w(q, "wire", "cash", "check", "ach")):
                how = {"wire": frozenset({"wire"}), "check": frozenset({"check"}), "ach": frozenset({"ach"})}.get(self.text(r - 1), CASH_KINDS)
                yield Bits((Cond("none_of", (Cond("method", how, self.at(q), self.to(r)),), self.at(i), self.to(r)),)), r
            elif j != i and (q := self.w(m, "a", "an")):
                for of_a_kind, senses, _, _, _, r in self.nominal(q, ()):
                    if r > q and len(senses) == 1 and not any(c.kind in ("amount", "day", "rel") for c in of_a_kind):
                        yield Bits((Cond("none_of", (*of_a_kind, *senses[0]), self.at(i), self.to(r)),)), r
        if j != i and not be:
            for happened, way, m in self.verb(j, _HAPPENED):
                for bits, q in self.adjuncts(m, left=3, participles=False):
                    conds = bits.conds if way == "light" or happened in ("went", "came", "left") else self.settle(way, None, bits, self.at(j), self.to(m))
                    if conds is not None and (conds or bits.measures):
                        yield replace(bits, conds=conds), q
        if be:
            yield from ((b, q) for b, q in self._spread(k) if b.measures)
        if m := self.w(i, "that followed", "which followed", "that came after", "following", "made after", "sent after", "that preceded", "which preceded", "that came before", "preceding"):
            ahead = "preced" in self.words(i, m) or "before" in self.words(i, m)
            for anchor, q in self._event(m):
                yield Bits((Cond("rel", Rel(-36_500 if ahead else 0, 0 if ahead else 36_500, "order", anchor), self.at(i), self.to(q)),)), q
        # "the deposit the customer made", but in "one day after a deposit, the customer received a wire" the customer begins the main clause.
        if not be and not (j == i and i and self.text(i - 1) == ","):
            for name, m in self.party(j):
                m2, _ = self.in_turn(m, "had", "has")
                for _, (acting, by), q in self.verb(m2, _ACTIVE):
                    if j == i and (self.kind(q) in ("M", "Q") or self.text(q) in ("a", "an", "another", "the", "several", "$")):
                        continue  # "after a deposit the customer received a wire": the verb has its own object, so it is no "deposit the customer received"
                    if acting in ("in", "out"):
                        side = (Cond("from" if acting == "out" else "to", name, self.at(j), self.to(q)), *((Cond("method", frozenset({by}), self.at(m), self.to(q)),) if by else ()))
                        for bits, r in self.adjuncts(q, left=2, participles=False):
                            yield replace(bits, conds=(*side, *bits.conds)), r
        for _, doing, m in self.verb(i, _INFINITIVES):
            for bits, q in self.adjuncts(m, left=3, participles=False):
                conds = bits.conds if doing == "light" else self.settle(doing, None, bits, self.at(i), self.to(m))
                if conds is not None:
                    yield replace(bits, conds=conds), q
        for phrase, (doing, method), m in self.verb(k, _PARTICIPLES):
            for bits, q in self.adjuncts(m, left=3, participles=False):
                if q == m and doing == "light" and not be and phrase not in ("posted", "reviewed", "noted", "listed"):
                    continue
                conds = self.settle(doing, method, bits, self.at(k), self.to(m))
                if conds is not None:
                    yield replace(bits, conds=conds), q

    def settle(self, doing: str, method: str | None, bits: Bits, start: int, end: int) -> tuple[Cond, ...] | None:
        """Turn "sent ... by X" into who paid and who was paid. None when the records could not show who acted."""
        out: list[Cond] = []
        told = False
        for cond in bits.conds:
            if cond.kind == "by":
                home = cond.value.key == HOME
                if doing == "out":
                    out.append(Cond("from", cond.value, min(start, cond.start), cond.end))
                    told = True
                elif doing == "in":
                    out.append(Cond("to", cond.value, min(start, cond.start), cond.end))
                    told = True
                elif home:
                    out.append(cond)
                else:
                    if doing != "light":
                        return None
                    out.append(Cond("from", cond.value, cond.start, cond.end))
                continue
            if doing == "in" and cond.kind == "to" and cond.value.key != HOME:
                return None  # nothing is received to somebody
            told = told or (cond.kind == "to" and (cond.value.key == HOME or doing == "in")) or (cond.kind == "from" and (cond.value.key != HOME or doing == "out"))
            out.append(cond)
        if doing in ("deposit", "in") and not (doing == "in" and told and any(c.kind == "to" for c in out)):
            out.append(Cond("way", True, start, end))
        elif doing == "withdraw" or (doing == "out" and not told):
            out.append(Cond("way", False, start, end))
        elif doing in ("in", "out"):  # "sent from the account to X": the two names already say which way
            first = next(i for i, c in enumerate(out) if c.kind in ("to", "from"))
            out[first] = replace(out[first], start=min(start, out[first].start))
        if method:
            out.append(Cond("method", frozenset({method}), start, end))
        return tuple(out)

    # ── sets of transactions ──

    def determiner(self, i: int) -> Iterator[tuple[dict[str, Any], int]]:
        """Which and how many: "all of the", "three of the five", "at least two", "no", "the only"."""

        def with_number(quant: str, j: int, **more: Any) -> Iterator[tuple[dict[str, Any], int]]:
            found = self.number(j)
            if found is not None:
                yield {"quant": quant, "number": found[0], **more}, found[1]
            yield {"quant": quant, **more}, j

        if j := self.w(i, "none of", "not one of", "no"):
            j = (self.p(j, _THE) or j) if self.text(i) != "no" else (self.w(j, "single", "individual") or j)
            yield from with_number("no", j)
            if self.text(i) == "no" and (k := self.w(j, "further", "additional", "other", "more")):
                yield {"quant": "no other"}, k  # besides those the sentence has named
        if j := self.w(i, "each successive", "each subsequent", "every subsequent"):
            yield {"quant": "every"}, j
        if j := self.w(i, "all of", "all", "each of", "every one of", "every", "each", "each one of", "any of", "any", "each and every", "every single"):
            quant = "any" if self.text(i) == "any" else "every"
            for det, k in with_number(quant, self.p(j, _THE) or j):
                yield det, k
                if "number" in det and (m := self.w(k, "of")):
                    yield det, self.p(m, _THE) or m
        for words, quant in _each(((_MOST, "most"), (_HALF, "half"), (_NEARLY, "nearly"))):
            if j := self.p(i, words):
                yield {"quant": quant}, self.p(j, _THE) or j
        if (j := self.w(i, "all but", "all except")) and (found := self.number(j)) and (k := self.w(found[1], "of")):
            yield {"quant": "but", "number": found[0]}, self.p(k, _THE) or k
        if j := self.w(i, "both of", "both"):
            yield {"quant": "every", "number": 2}, self.p(j, _THE) or j
        if (j := self.w(i, "the only", "the sole")) or ((h := self.p(i, _HOME) or self.w(i, "its", "their", "his", "her")) and (j := self.w(self.w(h, "'s") or h, "only", "sole"))):
            yield from with_number("only", j)
        if j := self.p(i, _ONLY):
            if found := self.number(j):
                yield {"quant": "count", "number": found[0]}, found[1]
        for words, bound in _each(((_AT_LEAST, "at_least"), (_AT_MOST, "at_most"), (("more than", "over"), "over"), (("fewer than", "less than", "under"), "under"), (_ABOUT, "about"))):
            if (j := self.p(i, words)) and (found := self.number(j)):
                yield {"quant": "count", "number": found[0], "bound": bound}, found[1]
        lead = self.w(i, "a total of", "a combined total of", "a series of", "some", "another", "an additional", "a further") or i
        if (found := self.number(lead)) is not None:
            quant = "another" if self.text(i) in ("another", "an", "a") and lead != i and "total" not in self.text(i + 1) and self.text(i + 1) != "combined" else "count"
            if j := self.w(found[1], "of"):
                m = self.p(j, _THE) or j
                whole = self.number(m)
                if whole is not None:
                    yield {"quant": "count", "number": found[0], "whole": whole[0]}, whole[1]
                if m != j:
                    yield {"quant": "count", "number": found[0], "part": True}, m
            yield {"quant": quant, "number": found[0]}, self.w(found[1], "more", "additional", "further") or found[1]
        if j := self.w(i, "a single", "one single"):
            yield {"quant": "count", "number": 1}, j
        if j := self.w(i, "another", "a further", "an additional", "a second", "a third"):
            yield {"quant": "another"}, j
        if j := self.w(i, "a", "an"):
            yield {"quant": "a"}, j
        if (j := self.w(i, "the following")) and self.t[-1].kind == ":":
            yield {"quant": "bare"}, j  # "made the following deposits:", which the lines below set out
        if j := self.p(i, _THE):
            yield from with_number("the", j)
            if (told := self.number(j)) is not None and self.text(i) in ("those", "these", "the"):
                yield {"quant": "those", "number": told[0]}, told[1]
        if self.kind(i) in ("D", "P") and self.text(i + 1) == "'s" and (cond := self._day_cond(i)) is not None:
            yield from with_number("the", i + 2, conds=(cond,))
        for name, j in self.party(i):
            if self.text(j) == "'s":
                conds = () if name.key == HOME else (Cond("from", name, self.at(i), self.to(j + 1)),)
                yield from with_number("the", j + 1, conds=conds)
        if self.home_known and (j := self.p(i, _HOME)) and self.text(j) == "'s":
            yield from with_number("the", j + 1)
        yield {"quant": "bare"}, i

    def nominal(self, i: int, done: Sequence[Claim]) -> Iterator[tuple[tuple[Cond, ...], tuple[tuple[Cond, ...], ...], bool, str, tuple[int, int], int]]:
        """Adjectives and a noun: conditions, meanings of the noun, plural, label, where the noun stands, next position."""

        def more(j: int, conds: tuple[Cond, ...], left: int) -> Iterator[tuple[tuple[Cond, ...], tuple[tuple[Cond, ...], ...], bool, str, tuple[int, int], int]]:
            methods = [c for c in conds if c.kind == "method"]
            others = [c for c in conds if c.kind != "method"]
            described = any(c.kind in ("words", "at", "from", "to", "party") for c in conds)
            yield from self._head(j, others, methods, described, done)
            if j == i:
                yield from self._no_head(j, done)
            last = conds[-1] if conds else None
            if last is not None and last.kind == "words" and last.end == self.to(j):  # "a Venmo cashout", "eight card sales batches"
                yield tuple(conds), ((),), self.text(j - 1).endswith("s"), " ".join(singular(w) for w in last.value), (last.start, last.end), j
            if left:
                for cond, k in self._adjectives(j):
                    yield from more(k, (*conds, cond) if cond is not None else conds, left - 1)

        yield from more(i, (), 6)

    def _head(self, j: int, conds: list[Cond], methods: list[Cond], described: bool, done: Sequence[Claim]) -> Iterator[tuple[tuple[Cond, ...], tuple[tuple[Cond, ...], ...], bool, str, tuple[int, int], int]]:
        for size in (2, 1):
            words = " ".join(t.text for t in self.t[j : j + size] if t.kind == "w")
            if size == 2 and " " not in words:
                continue
            plural = words in _PLURALS
            noun = _PLURALS.get(words, words)
            if noun not in _NOUNS:
                continue
            label, meanings = _NOUNS[noun]
            where = (self.at(j), self.to(j + size))
            if label == "fee" and methods:
                named = tuple(Cond("words", (w,), m.start, m.end) for m in methods for w in (self.t[next(i for i, t in enumerate(self.t) if t.start == m.start)].text,))
                yield (*conds, *named), tuple(tuple(replace(c, start=where[0], end=where[1]) for c in m) for m in meanings), plural, label, where, j + size
                continue
            if methods or described:
                # "cash deposit", "payroll debit": the first word says what kind, the noun only which way the money went
                meanings = tuple(dict.fromkeys(tuple(c for c in m if c.kind == "way") for m in meanings[:1])) if noun not in ("wire", "check", "ach") and label != "fee" else meanings
            if not methods and noun in ("deposit", "withdrawal", "credit", "debit", "transaction", "payment", "transfer"):
                # "took in more of the cash than any other branch: three of the seven deposits": the seven cash deposits
                spoken = next((c for claim in reversed(done) if claim.group is not None for c in (*claim.group.conds, *claim.group.meanings[0]) if c.kind == "method"), None)
                if spoken is not None:
                    meanings = (*meanings, (*meanings[0], spoken))
            extra: list[Cond] = [replace(m, start=m.start if m.start >= 0 else where[0], end=where[1]) for m in methods]
            if methods and noun not in ("wire", "check", "fee"):
                label = _joined_label(methods, noun, label)
            located = tuple(tuple(replace(c, start=where[0], end=where[1]) for c in m) for m in meanings)
            yield (*conds, *extra), located, plural, label, where, j + size
            if k := self.w(j + size, "amounts", "activity", "volume"):
                yield (*conds, *extra), located, True, label, where, k
            if noun in ("deposit", "withdrawal") and not methods and (k := self.w(j + size, "of cash", "of currency", "of u.s. currency", "in cash", "in currency")):
                yield (*conds, *extra, Cond("method", CASH_KINDS, where[0], self.to(k))), tuple(tuple(c for c in m if c.kind == "way") for m in located[:1]), plural, f"cash {noun}", where, k
            if k := self.w(j + size, "out"):
                yield (*conds, *extra, Cond("way", False, where[0], self.to(k))), located, plural, label, where, k

    def _no_head(self, j: int, done: Sequence[Claim]) -> Iterator[tuple[tuple[Cond, ...], tuple[tuple[Cond, ...], ...], bool, str, tuple[int, int], int]]:
        """The noun is left out: "the highest", "eight were received by it", "the $90,000 received from Orchard Lane"."""
        for value, k in self.value(j):
            if not value.bound:
                yield (Cond("amount", value, value.start, value.end),), ((),), False, "transaction", (value.start, value.end), k
        spoken = [g for c in reversed(done) for g in ((*c.other, c.group) if c.form == "same" else (c.group,)) if g is not None]
        before = next((g for g in spoken if g.pick), None) or next(iter(spoken), None) or self.inherited
        if before is not None and before.pick:
            before = replace(before, pick="")
        if before is not None and j > 0 and (self.kind(j) != "w" or self.p(j, _BE) or self.p(j, tuple(_HAPPENED)) or self.p(j, _TOTALED) or self.p(j, _RANGED) or self.w(j, "of", "to", "from", "for", "at", "on", "averaged", "by")):
            yield before.conds, before.meanings, True, before.label, (self.at(j - 1), self.to(j)), j

    def _own_words(self, j: int, *, least: int = 1) -> Iterator[tuple[Cond, int]]:
        """Words the bank itself printed, in a row: "card sales", "returned item", "batch 0105"."""
        found: list[tuple[Cond, int]] = []
        for size in range(least, 6):
            run = self.t[j : j + size]
            if len(run) < size or any(t.kind not in ("w", "Q") for t in run):
                break
            words = tuple(w for t in run for w in name_words(t.text))
            if not words or not self.printed(words):
                break
            if _is_a_kind(tuple(t.text for t in run)):
                continue  # "outgoing wire" is read by the grammar; as printed words it would also find "OUTGOING WIRE FEE"
            if all(w in _STRUCTURE or w in _JOINING for w in words):
                continue  # "the balance", where some payment happens to be noted "balance"
            if any(w not in _WEAK for w in words) or (len(words) > 1 and any(w not in _JOINING for w in words)):
                found.append((Cond("words", words, self.at(j), self.to(j + size)), j + size))
        yield from reversed(found)

    def _adjectives(self, j: int) -> Iterator[tuple[Cond | None, int]]:
        token = self.t[j] if j < self.n else None
        if token is None:
            return
        if token.kind == "N" and token.name is not None:
            k = self.w(j + 1, "'s") or (self.w(j + 1, "branch", "branch office", "location", "office", "banking center", "branch location", "store", "site") if token.name.place else 0) or j + 1
            named = Cond("at" if token.name.place else "party", token.name, token.start, self.to(k))
            called = self._place_noun(j + 1, k)
            yield (Cond("both", (named, *called), token.start, self.to(k)) if called else named), k
            return
        if token.kind in ("D", "P") and (cond := self._day_cond(j)) is not None:
            for days, k in self.days(j):  # "the March 5 and March 7 cash deposits"
                spans = [self._day_cond(self.t.index(d)) for d in days]
                yield Cond("one_of", tuple((c,) for c in spans if c is not None), token.start, self.to(k)), k
            yield cond, self.w(j + 1, "'s") or j + 1
            return
        if token.kind == "M":
            for value, k in self.value(j):
                yield Cond("amount", value, value.start, value.end), k
            return
        for words, cond in _ADJECTIVES:
            if k := self.p(j, words):
                yield replace(cond, start=token.start, end=self.to(k)), k
        yield from self._own_words(j)
        if k := self.p(j, _EMPTY_ADJECTIVES):
            yield None, k

    @_remembered
    def group(self, i: int, done: Sequence[Claim], *, bare_ok: bool = True) -> Iterator[tuple[Group, int]]:
        k = self.w(i, "the") or i
        if self.kind(k) == "K":  # "check number 1042"
            fact = self.t[k].fact
            assert fact is not None
            named = Cond("check", str(int(fact.word)), self.at(k), self.to(k + 1))
            is_check = Cond("method", frozenset({"check"}), self.at(k), self.to(k + 1))
            for bits, m in self.adjuncts(k + 1, plural=False):
                if m > k + 1 and self.text(m - 1) == ",":
                    continue
                yield Group(self.at(i), self.to(m), "the", conds=(named, is_check, *bits.conds), bits=Bits((), bits.measures, bits.lists), plural=False, label="check", head=(self.at(k), self.to(k + 1)), comma=self.comma(k + 1, m)), m
        token = self.t[self.w(i, "transaction", "payment", "wire", "the transaction", "transfer", "single transfer", "single payment", "outbound transfer", "the transfer", "wire transfer", "single wire") or i] if i < self.n - 1 else None
        if token is not None and token.kind == "N" and token.name is not None and token.name.key.startswith("tx:"):
            j = self.t.index(token) + 1
            named = Cond("party", token.name, token.start, token.end)
            for bits, k in self.adjuncts(j, plural=False):
                yield Group(self.at(i), self.to(k), "the", conds=(named, *bits.conds), bits=Bits((), bits.measures, bits.lists), plural=False, head=(token.start, token.end)), k
        for det, j in self.determiner(i):
            quant = det["quant"]
            if quant == "bare" and not bare_ok:
                continue
            size = det.get("number")
            fixed_at = j
            j = self.w(j, "single", "individual") if self.p(self.w(j, "single", "individual"), _LARGEST + _SMALLEST) else j
            for pick, words in _each((("", ()), ("largest", _LARGEST), ("smallest", _SMALLEST), ("first", _FIRST), ("last", _LAST), ("nth", _NTH if quant == "the" and size is None else ()))):
                k = self.p(j, words) if words else j if not pick else 0
                if (words or pick) and not k:
                    continue
                number = _NTH.index(self.text(j)) + 2 if pick == "nth" else size
                if pick and pick != "nth":
                    k = self.w(k, "single", "individual") or k
                    if number is None and (found := self.number(k)) is not None:
                        number, k = found
                fixed_at = max(fixed_at, k)
                if pick and (q := self.w(k, "of")):
                    for inner, r in self.group(q, done):
                        if inner.quant in ("the", "bare", "every") and not inner.pick:
                            # "the smallest of the seven transfers": the seven is a statement of its own.
                            yield replace(inner, start=self.at(i), quant="the", number=number, whole=inner.number, pick=pick, plural=bool(number and number > 1 and pick != "nth"), det=(self.at(i), max(inner.det[1], self.to(q)))), r
                if not pick and quant in ("the", "every") and number is None and self.kind(k) == "M":
                    for amounts, q in self.values(k):
                        for conds, meanings, plural, label, head, m in self.nominal(q, done):
                            for bits, r in self.adjuncts(m) if plural else ():
                                listed_amounts = Items(tuple((Cond("amount", v, v.start, v.end),) for v in amounts), self.at(k), self.to(q))
                                chosen = Cond("one_of", listed_amounts.items, self.at(k), self.to(q))
                                yield Group(self.at(i), self.to(r), "the", len(amounts), conds=(*conds, chosen, *bits.conds), meanings=meanings, bits=Bits((), bits.measures, (listed_amounts, *bits.lists)), label=label, head=head,
                                            det=(self.at(i), self.to(k)) if k > i else (-1, -1), comma=self.comma(m, r)), r
                for conds, meanings, plural, label, head, m in self.nominal(k, done):
                    if quant in ("a", "another") and plural and number is None:
                        continue
                    size_said = 1 if quant == "only" and not plural and number is None else number  # "the only wire": there is no second one
                    plain = plural or bool(number and number > 1 and pick != "nth")
                    if label == "check":
                        for by_number, r in self._checks_by_number(i, m, quant, conds, meanings, head):
                            yield replace(by_number, number=number or by_number.number, det=(self.at(i), self.to(fixed_at)) if fixed_at > i else (-1, -1)), r
                    listed_ids: list[tuple[Cond, ...]] = []
                    at = m
                    while self.kind(at) == "N" and (event := self.t[at].name) is not None and event.key.startswith("tx:"):  # "three wires TX-1, TX-2 and TX-3"
                        listed_ids.append((Cond("party", event, self.at(at), self.to(at + 1)),))
                        k2 = self.w(at + 1, ", and", ",", "and")
                        if not k2 or self.kind(k2) != "N":
                            m, conds = at + 1, (*conds, Cond("one_of", tuple(listed_ids), self.at(m), self.to(at + 1)))
                            break
                        at = k2
                    for bits, q in self.adjuncts(m, plural=plain):
                        if q > m and self.text(q - 1) == ",":
                            continue
                        kept = tuple(c for c in conds if c.kind != "day") if any(c.kind == "day" for c in bits.conds) else conds
                        yield Group(
                            self.at(i), self.to(q), quant, size_said, det.get("bound", ""), det.get("whole"), pick, (*det.get("conds", ()), *kept, *bits.conds), meanings,
                            Bits((), bits.measures, bits.lists, bits.average), plain, label, head, (self.at(i), self.to(fixed_at)) if fixed_at > i else (-1, -1), comma=self.comma(m, q),
                        ), q

    def _neither(self, i: int, done: Sequence[Claim]) -> Iterator[tuple[tuple[Group, ...], int]]:
        """ "no cash deposits or withdrawals"."""
        if not (j := self.w(i, "no")):
            return
        for conds, meanings, _, label, head, m in self.nominal(j, done):
            if k := self.w(m, "or", "and"):
                for more, others, _, second, where, q in self.nominal(k, done):
                    shared = tuple(c for c in conds if c.kind == "method") if not any(c.kind == "method" for c in more) else ()
                    for bits, r in self.adjuncts(q, left=3):
                        if bits.measures or bits.lists:
                            continue
                        yield (Group(self.at(i), self.to(r), "no", conds=(*conds, *bits.conds), meanings=meanings, label=label, head=head, det=(self.at(i), self.to(j))),
                               Group(self.at(i), self.to(r), "no", conds=(*shared, *more, *bits.conds), meanings=others, label=second, head=where, det=(self.at(i), self.to(j)))), r

    def _checks_by_number(self, i: int, at: int, quant: str, conds: tuple[Cond, ...], meanings: tuple[tuple[Cond, ...], ...], head: tuple[int, int]) -> Iterator[tuple[Group, int]]:
        """ "Checks 1041 and 1042, each for $1,850.00"."""
        entries: list[tuple[Cond, ...]] = []
        j = self.w(at, "numbers", "nos.", "number", "no.", "#", "numbered", ", number", ", no.", ", #", ", numbered", ", numbers", ", check number", "( number", "( #", "( no.") or at
        while self.kind(j) == "Q":
            fact = self.t[j].fact
            assert fact is not None
            number = int(fact.amount)
            if entries and self.text(j - 1) in ("through", "to") and 0 < number - int(entries[-1][0].value) <= 60:
                entries += [(Cond("check", str(n), self.at(j), self.to(j + 1)),) for n in range(int(entries[-1][0].value) + 1, number)]
            entries.append((Cond("check", str(number), self.at(j), self.to(j + 1)),))
            for bits, q in self.adjuncts(j + 1, plural=len(entries) > 1):
                if q > j + 1 and self.text(q - 1) == ",":
                    continue
                listed = Items(tuple(entries), self.at(at), self.to(j + 1))
                chosen = Cond("one_of", tuple(entries), self.at(at), self.to(j + 1))
                yield Group(self.at(i), self.to(q), "the", len(entries), conds=(*conds, chosen, *bits.conds), meanings=meanings, bits=Bits((), bits.measures, (listed, *bits.lists)),
                            plural=len(entries) > 1, label="check", head=head), q
            k = self.w(j + 1, ", and", "and", ",", "through", "to")
            if not k:
                return
            j = k

    @_remembered
    def mass(self, i: int) -> Iterator[tuple[Group, int]]:
        """Money spoken of as a substance: "cash withdrawn at the branches", "the money credited to the account"."""
        j, amount = i, "mass"
        for words, quant in _each(((("the only", "the sole"), "only"), (("the",), "whole"), (("all of the", "all the", "all"), "every"), (("any",), "any"), (("no",), "no"), (tuple(x for x in _MOST if x != "most") + ("most",), "most"), (_HALF, "half"), (_NEARLY, "nearly"))):
            if (k := self.p(i, words)) and amount == "mass":
                j, amount = self.w(k, "the") or k, quant
        det = (self.at(i), self.to(j)) if j > i else (-1, -1)
        in_currency: tuple[Cond, ...] = ()
        while k := self.p(j, _EMPTY_ADJECTIVES) or self.p(j, tuple(_CURRENCY_WORDS)):
            if self.text(j) in _CURRENCY_WORDS:
                in_currency = (Cond("currency", _CURRENCY_WORDS[self.text(j)], self.at(j), self.to(k)),)
            j = k
        word = self.text(j)
        if self.kind(j) == "w" and word in _MASS:
            label, base = _MASS[word]
            meanings: tuple[tuple[Cond, ...], ...] = tuple((*m, *in_currency) for m in base)
            located = tuple(tuple(replace(c, start=self.at(j), end=self.to(j + 1)) for c in m) for m in meanings)
            for bits, k in self.adjuncts(j + 1):
                yield Group(self.at(i), self.to(k), amount, None, conds=bits.conds, meanings=located, bits=Bits((), bits.measures, bits.lists), label=label, head=(self.at(j), self.to(j + 1)), det=det, mass=True, comma=self.comma(j + 1, k)), k
        front: tuple[Cond, ...] = ()
        at = j
        token = self.t[j] if j < self.n else None
        if token is not None and token.kind == "N" and token.name is not None and not token.name.place:  # "Kestrel Fabrication payroll", "Northwind's funds"
            at = self.w(j + 1, "'s") or j + 1
            front = (Cond("party", token.name, token.start, self.to(at)),)
        if self.kind(at) == "w" and self.text(at) in self.memo_words and self.text(at) in ("payroll", "salary", "rent", "interest", "zelle", "venmo", "paypal"):
            for bits, k in self.adjuncts(at + 1):
                named = Cond("words", (self.text(at),), self.at(at), self.to(at + 1))
                yield Group(self.at(i), self.to(k), amount, conds=(*front, named, *bits.conds), bits=Bits((), bits.measures, bits.lists), label=f"{self.text(at)} payment", head=(self.at(at), self.to(at + 1)), det=det, mass=True), k
        if front and self.w(at, "funds", "money"):
            for bits, k in self.adjuncts(at + 1):
                yield Group(self.at(i), self.to(k), amount, conds=(*front, *bits.conds), bits=Bits((), bits.measures, bits.lists), head=(self.at(at), self.to(at + 1)), det=det, mass=True), k
        j = self.w(j, "total") or j
        if self.text(j) in _MASS and self.text(j + 1) in ("in", "out") and self.kind(j + 2) not in ("D", "P", "C", "N", "M") and not self.p(j + 2, _THE):
            label, meanings = _MASS[self.text(j)]
            way = Cond("way", self.text(j + 1) == "in", self.at(j + 1), self.to(j + 2))
            for bits, k in self.adjuncts(j + 2):
                yield Group(self.at(i), self.to(k), amount, conds=(way, *bits.conds), meanings=tuple(tuple(replace(c, start=self.at(j), end=self.to(j + 1)) for c in m) for m in meanings),
                            bits=Bits((), bits.measures, bits.lists), label="credit" if way.value else "debit", head=(self.at(j), self.to(j + 2)), det=det, mass=True), k
        if (j := self.w(i, "everything", "all money", "all funds")) and (k := self.w(j, "credited to", "that came into", "coming into", "received in")) and (m := self.p(k, _HOME)):
            yield Group(self.at(i), self.to(m), "every", conds=(replace(_WAY_IN, start=self.at(i), end=self.to(m)),), label="credit", head=(self.at(i), self.to(m))), m
        if (j := self.w(i, "everything", "all money", "all funds")) and (k := self.w(j, "debited from", "paid out of", "leaving", "sent from")) and (m := self.p(k, _HOME)):
            yield Group(self.at(i), self.to(m), "every", conds=(replace(_WAY_OUT, start=self.at(i), end=self.to(m)),), label="debit", head=(self.at(i), self.to(m))), m

    # ── clauses ──

    def clause(self, i: int, done: Sequence[Claim], *, nested: bool = False) -> Iterator[tuple[Claim, int]]:
        for lead, j in self._leads(i, done):
            opening = done[0].frame if done else ()
            if opening and i and self.text(i - 1) in ("and", "while") and not any(c.kind == "day" for c in lead.conds):
                for claim, k in self._core(j, done, lead + Bits(opening), nested=nested):
                    yield replace(claim, start=min(claim.start, self.at(i))), k
            if any(c.kind == "day" for c in lead.conds):
                done = tuple(replace(c, group=replace(c.group, conds=tuple(x for x in c.group.conds if x.kind != "day"))) if c.group is not None else c for c in done)
            for claim, k in self._core(j, done, lead, nested=nested):
                yield replace(claim, start=min(claim.start, self.at(i)), frame=tuple(c for c in lead.conds if c.kind == "day") if not done else (),
                              loose=bool(opening) and i > 0 and self.text(i - 1) in ("and", "while") and not lead.conds and not claim.dated()), k

    def _leads(self, i: int, done: Sequence[Claim], left: int = 3) -> _Found:
        if left:
            for source in (self.when, self.who):
                for bits, j in source(i):
                    comma = self.w(j, ",", ":")
                    for more, k in self._leads(comma or j, done, left - 1):
                        if not comma and any(c.kind == "rel" and c.value.anchor is not None for c in bits.conds) and any(c.kind == "day" for c in more.conds):
                            continue  # "One day after receiving $58,250 on August 25, the company ...": it was received on August 25
                        yield bits + more, k
            if j := self.p(i, _MANNER):
                yield from self._leads(self.w(j, ",") or j, done, left - 1)
            for words, edge in _each(((_LAST_DAY, "last"), (_FIRST_DAY, "first"))):
                if (j := self.p(i, words)) and i and self.kind(i - 1) in (",", "D"):
                    for more, k in self._leads(self.w(j, ",") or j, done, left - 1):
                        yield Bits((Cond("edge_day", edge, self.at(i), self.to(j)),)) + more, k
            if j := self.p(i, _ALSO_NOTED):
                yield from self._leads(j, done, left - 1)
            if j := self.w(i, "in addition to", "besides", "along with", "apart from", "aside from", "as well as"):  # it says that they are there, and no more
                for sets, k in (*(((g,), q) for g, q in self.mass(j)), *self._sets(j)):
                    if (m := self.w(k, ",")) and all(g.pick == "" for g in sets):
                        for more, q in self._leads(m, done, left - 1):
                            yield Bits((Cond("there_are", sets, self.at(i), self.to(k)),)) + more, q
            for words, inflow in ((_OUTBOUND, False), (_INBOUND, True)):  # "On the outbound side, four wires were sent"
                if j := self.p(i, words):
                    side = Bits((Cond("way", inflow, self.at(i), self.to(j)),))
                    for more, k in self._leads(self.w(j, ",") or j, done, left - 1):
                        yield side + more, k
            if j := self.p(i, _EXCLUDING):
                for without, k in (*(((g,), q) for g, q in self.mass(j)), *self._sets(j)):
                    if (m := self.w(k, ",")) and not any(g.bits.measures or g.bits.lists or g.number is not None for g in without):
                        left_out = tuple(Cond("none_of", (*g.conds, *g.meanings[0]), self.at(i), self.to(k)) for g in without)
                        for more, q in self._leads(m, done, left - 1):
                            yield Bits(left_out) + more, q
            if j := self._observed(i):
                yield from self._leads(j, done, left - 1)
            if j := self.w(i, "on average", "on average ,"):
                for more, k in self._leads(j, done, left - 1):
                    yield more + Bits(average=True), k
        yield Bits(), i

    def _observed(self, i: int) -> int:
        """Step over "A review of the account disclosed that": it says who looked, not what happened."""
        j = self.w(i, "the", "a", "our", "this", "bank", "an", "these") or i
        k = self.p(j, _OBSERVERS)
        if not k:
            return 0
        if m := self.w(k, "of", "on", "for"):
            whose = next((q for _, q in self.party(m)), 0) or self.w(m, "the account activity", "the account history", "the transaction activity", "account activity", "the records", "the statements", "the activity", "the export")
            k = whose or k
        k = self.p(k, _WHOLE_PERIOD) or k
        done = self.p(self.w(k, "also", "further") or k, _OBSERVED)
        return (self.w(done, "that") or done) if done else 0

    def _core(self, i: int, done: Sequence[Claim], lead: Bits, *, nested: bool) -> Iterator[tuple[Claim, int]]:
        observed = self._observed_before(i)
        for pair, k in self._neither(i, done):
            both = tuple(Claim("rows", g.start, g.end, self._framed(g, lead)) for g in pair)
            if observed or self.p(i - 1, ("were", "had", "was")):
                yield Claim("all", self.at(i), self.to(k), other=both), k
            if (be := self.p(k, _BE)) and (m := self.p(be, tuple(x for x in _PARTICIPLES if _PARTICIPLES[x][0] == "light"))):
                for bits, q in self.adjuncts(m, left=3):
                    if not bits.measures and not bits.lists:
                        yield Claim("all", self.at(i), self.to(q), other=tuple(replace(c, scope=bits) for c in both)), q
        if self.p(i, _BE) == 0 and (group_at := observed):
            for group, k in self.group(i, done):
                for bits, m in self.adjuncts(k, plural=group.plural):
                    if group_at:
                        yield Claim("rows", self.at(i), self.to(m), self._framed(group, lead), bits), m
            for group, k in self.mass(i):
                yield Claim("rows", self.at(i), self.to(k), self._framed(group, lead)), k
        if j := self.p(i, _SHOWS):
            j = self.w(j, "that") or j
            yield from self._core(j, done, lead, nested=nested)
            for group, k in self.group(j, done):
                yield Claim("rows", self.at(i), self.to(k), self._framed(group, lead)), k
        if j := self.p(i, _THERE):
            for listed_sets, k in self._group_list(j, done):
                if len(listed_sets) > 1:
                    for shared, m in self.adjuncts(k, left=2):
                        if not shared.measures and not shared.lists:
                            yield Claim("all", self.at(i), self.to(m), other=tuple(Claim("rows", g.start, g.end, self._framed(g, lead), shared) for g in listed_sets)), m
            for group, k in self.group(j, done):
                for bits, m in self.adjuncts(k, plural=group.plural):
                    yield Claim("rows", self.at(i), self.to(m), self._framed(group, lead), bits), m
        if not nested:
            yield from self._balance(i, lead)
            yield from self._statistic(i, done, lead)
            yield from self._more(i, lead)
            yield from self._share(i, done, lead)
            yield from self._of_which(i, done, lead)
            yield from self._never(i, done, lead)
            yield from self._leaving(i)
            yield from self._role_located(i, lead)
            yield from self._people(i, done, lead)
            yield from self._portion(i, done, lead)
            yield from self._starts_or_ends(i, done, lead)
            yield from self._month_saw(i, done, lead)
            yield from self._opened_or_closed(i, lead)
            yield from self._fee_on_each(i, done, lead)
            yield from self._only_through(i, done, lead)
            yield from self._each_their_own(i, done, lead)
            yield from self._each_larger(i, done, lead)
            yield from self._nobody_else(i, done, lead)
            yield from self._first_or_last_of_all(i, done, lead)
            yield from self._are_of_a_kind(i, done, lead)
            yield from self._note_says(i, done, lead)
            yield from (found for found in self._net(i, lead) if found[0].form != "difference" or len(done) > 1)
            yield from self._of_the_sum(i, done, lead)
            for found, j in self.values(i):  # "$9,250.00 and $9,800.00 in cash were deposited on March 12 and March 14"
                listed = Items(tuple((Cond("amount", v, v.start, v.end),) for v in found), self.at(i), self.to(j))
                several = Group(self.at(i), self.to(j), "bare", bits=Bits(lists=(listed,)), label="transaction", head=(self.at(i), self.to(j)))
                for bits, k in self.adjuncts(j, left=2):
                    yield from ((c, q) for c, q in self._said_of_group(replace(several, conds=bits.conds), k, done, lead) if q > k)
        for group, j in self.group(i, done):
            if j == i and done and done[-1].group is not None and done[-1].group.whole is not None:
                continue  # "two of the three wires came from Ellsfield and totaled ...": those two, not all three
            yield from self._said_of_group(group, j, done, lead)
            if k := self.w(j, "and", ", and"):
                for second, m in self.group(k, done):
                    its = self.w(k, "its", "their", "the associated", "the related", "the corresponding", "the accompanying", "the wire's", "an associated", "a related", "a corresponding", "an accompanying")
                    if its and second.label == "fee":  # the fee of that wire, not any fee
                        second = replace(second, quant="the" if second.quant == "a" else second.quant, conds=(*second.conds, Cond("rel", Rel(0, 0, "day", group), self.at(k), self.to(its))))
                    if self.w(m, *_TOGETHER):
                        continue  # "A and B together took $9,200": said of both at once, see `_only_through`
                    if second.label != "transaction" or second.quant != "bare":
                        for claim, q in self._said_of_group(second, m, done, lead):
                            if claim.group is not None and claim.form == "rows" and q > m:
                                same_verb = replace(claim, group=self._framed(group, lead), start=group.start)
                                yield Claim("all", group.start, self.to(q), other=(same_verb, claim)), q
                        if not nested:
                            for value, moved, q in self._leaves(m):
                                posted = Claim("all", group.start, self.to(m), other=(Claim("rows", group.start, group.end, self._framed(group, lead)), Claim("rows", second.start, second.end, self._framed(second, lead))))
                                after = Claim("balance", group.start, self.to(q), None, Bits((Cond("rel", Rel(0, 0, "row"), self.at(m), self.to(q)),)), value=value, other=moved)
                                yield Claim("all", group.start, self.to(q), other=(posted, after)), q
        for group, j in self.mass(i):
            yield from self._said_of_group(group, j, done, lead)
        for start in (i, self.w(i, "a further", "another", "an additional", "a total of", "a combined", "a combined total of", "some")):
            if start or start == i:
                for value, j in self.value(start):
                    yield from self._said_of_money(value, j, lead, i, total=start != i and "total" in " ".join(t.text for t in self.t[i:start]))
        for value, j in self.value(i):
            if k := self.w(j, "in", "worth of", "of", "in total"):
                for group, m in self.group(k, done):
                    if group.quant == "bare" and group.label != "transaction" and not value.bound:
                        whole = replace(group, start=self.at(i), bits=group.bits + Bits(measures=(Measure("total", value, value.start, value.end),)))
                        yield from self._said_of_group(whole, m, done, lead)
                        if self._observed_before(i):
                            for bits, q in self.adjuncts(m):
                                yield Claim("rows", self.at(i), self.to(q), self._framed(whole, lead), bits), q
        for name, j in self.party(i):
            for claim, k in self._said_of_party(name, j, done, lead, i):
                yield replace(claim, actor=name), k
        if (named := self.t[i].name if self.kind(i) == "N" else None) is not None and (j := self.w(i + 1, ":")):
            for group, k in self.group(j, done):
                about = replace(group, start=self.at(i), conds=(*group.conds, Cond("at", named, self.at(i), self.to(i + 1))))
                yield Claim("rows", self.at(i), self.to(k), self._framed(about, lead)), k
        yield from self._ledger_words(i, lead)
        yield from self._said_of_place(i, done, lead)
        if done and not nested:
            yield from self._carried_on(i, done, lead)
        if not nested and not done and any(c.kind != "rel" for c in lead.conds) == bool(lead.conds):
            yield from self._fragment(i, lead)

    def _observed_before(self, i: int) -> bool:
        """Whether the words just before `i` were "the review identified" or "also noted was"."""
        for start in range(max(0, i - 12), i):
            if self._observed(start) == i or self.p(start, _ALSO_NOTED) == i:
                return True
        return False

    def _framed(self, group: Group, lead: Bits) -> Group:
        """Put the opening words ("Between June 3 and June 20, ...") on the set they frame."""
        return replace(group, conds=(*group.conds, *lead.conds), bits=group.bits + Bits((), lead.measures, lead.lists))

    def _said_of_group(self, group: Group, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        framed = self._framed(group, lead)
        i = self.w(i, ",") if self.text(i) == "," and i and not self.w(i, ", and", ", while", ", but") else i
        be = self.p(i, _BE)
        if be:
            yield from self._after_be(framed, be, done, lead, i)
        yield from self._active(framed, i, done, lead)
        if done and self.text(self.index_at(group.start) - 1) != ";":
            return  # a set named after a comma belongs to what came before it; on its own it would say less than the sentence does
        told = bool(group.bits.lists or group.bits.measures or any(c.kind == "party" and c.value.key.startswith("tx:") for c in group.conds))
        if self.is_end(i) and (told or (group.quant in ("a", "count", "no", "another") and not nested_which(self.t, group.start)) or (group.quant == "bare" and len(group.conds) > 1)):
            yield Claim("rows", group.start, self.to(i) if i else group.end, framed), i

    def _after_be(self, group: Group, i: int, done: Sequence[Claim], lead: Bits, at: int) -> Iterator[tuple[Claim, int]]:
        """ "were made at Elmwood", "were for $9,500 and $9,800", "was the $28,500 wire", "were approximately $8,886 each"."""
        floating = group
        j = i
        order: tuple[Cond, ...] = ()
        while k := self.p(j, _PASSING):
            word = self.text(j)
            if word in ("each", "all", "both") and floating.quant in ("the", "bare", "count"):
                floating = replace(floating, quant="every", number=2 if word == "both" else floating.number)
            if self.p(j, _THEN) == k:
                order = (*order, Cond("order", "after", self.at(j), self.to(k)))
            j = k
        for claim, k in self._were(floating, j, done, lead):
            yield replace(claim, scope=claim.scope + Bits(order)) if order else claim, k

    def _were(self, floating: Group, j: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        group = floating
        for _, (doing, method), k in self.verb(j, _PARTICIPLES):
            for bits, m in self.adjuncts(k, plural=group.plural):
                conds = self.settle(doing, method, bits, self.at(j), self.to(k))
                if conds is not None:
                    yield Claim("rows", group.start, self.to(m), floating, replace(bits, conds=conds)), m
        # what they were
        k = self.p(j, ("for", "in the amount of", "in the amounts of", "of", "in amounts of", "in amounts")) or j
        for value, m in self.value(k):
            each = self.p(m, _PER_ONE)
            end = each or m
            if floating.quant == "no":  # "no wire was larger than $146,000"
                for bits, q in self.adjuncts(end, plural=group.plural):
                    yield Claim("rows", group.start, self.to(q), floating, bits + Bits((Cond("amount", value, value.start, self.to(end)),))), q
                continue
            roles = ("average",) if lead.average else ("each",) if each or floating.quant == "every" or value.bound else ("each", "total")
            for role in roles:
                for bits, q in self.adjuncts(end, plural=group.plural):
                    yield Claim("rows", group.start, self.to(q), floating, bits + Bits(measures=(Measure(role, value, value.start, self.to(end)),))), q
        for found, m in self.values(k):
            q = self.w(m, ", respectively", "respectively") or m
            listed = Items(tuple((Cond("amount", v, v.start, v.end),) for v in found), found[0].start, self.to(m))
            yield Claim("rows", group.start, self.to(q), floating, Bits(lists=(listed,))), q
        for listed_items, m in self.items(j):
            for bits, q in self.adjuncts(m, plural=group.plural):
                yield Claim("rows", group.start, self.to(q), floating, bits + Bits(lists=(Items(listed_items, self.at(j), self.to(m)),))), q
        of_each = j > 0 and self.text(j - 1) == "each"  # "were each for $1,450": not what they add up to
        for bits, m in self.adjuncts(j, plural=group.plural):
            if m > j and not (of_each and any(x.role == "total" for x in bits.measures)):
                yield Claim("rows", group.start, self.to(m), floating, bits), m
        if m := self.w(j, "cash"):
            yield Claim("rows", group.start, self.to(m), floating, Bits((Cond("method", CASH_KINDS, self.at(j), self.to(m)),))), m
        # what they were equal to
        for other, m in self._group_list(j, done):
            yield Claim("same", group.start, self.to(m), floating, other=other), m

    def _sets(self, i: int) -> Iterator[tuple[tuple[Group, ...], int]]:
        """ "the wires", "the wires and their fees"."""
        for first, j in self.group(i, ()):
            yield (first,), j
            if k := self.w(j, "and", ", and"):
                its = self.w(k, "its", "their", "the associated", "the related", "the corresponding", "associated", "related")
                for second, m in self.group(its or k, ()):
                    if its and second.label == "fee":
                        second = replace(second, conds=(*second.conds, Cond("rel", Rel(0, 0, "day", replace(first, number=None)), self.at(k), self.to(its))))
                    yield (first, second), m

    def _group_list(self, i: int, done: Sequence[Claim], *, bare_ok: bool = False) -> Iterator[tuple[tuple[Group, ...], int]]:
        def more(at: int, have: tuple[Group, ...]) -> Iterator[tuple[tuple[Group, ...], int]]:
            for group, j in self.group(at, done, bare_ok=bare_ok):
                now = (*have, group)
                yield now, j
                if len(now) < 6 and (k := self.w(j, ", and", ",", "and")):
                    yield from more(k, now)

        yield from more(i, ())

    def _active(self, group: Group, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        j = i
        order: tuple[Cond, ...] = ()
        while k := self.w(j, *_THEN, *_ALSO, "all", "each", "both", "together", "had", "has", "have"):
            if self.text(j) in ("all", "each", "both"):
                group = replace(group, quant="every", number=2 if self.text(j) == "both" else group.number)
            if self.p(j, _THEN) == k:
                order = (*order, Cond("order", "after", self.at(j), self.to(k)))
            j = k
        for claim, k in self._did(group, j, done, lead):
            yield replace(claim, scope=claim.scope + Bits(order)) if order else claim, k

    def _did(self, group: Group, j: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        def finish(at: int, measure: Measure | None, cond: Cond | None = None, listed: Items | None = None) -> Iterator[tuple[Claim, int]]:
            for bits, m in self.adjuncts(at, plural=group.plural):
                extra = Bits((cond,) if cond is not None else (), (measure,) if measure is not None else (), (listed,) if listed is not None else ())
                yield Claim("rows", group.start, self.to(m), group, extra + bits), m

        if (k := self.w(j, "reached", "hit", "met", "touched")) and group.quant in ("no", "every", "a", "any"):
            for value, m in self.value(k):
                m = self.p(m, _LIMIT) or m
                yield from finish(m, None, Cond("amount", replace(value, bound="at_least"), self.at(j), self.to(m)))
        elif (k := self.w(j, "totals", "total", "totaled")) and self.kind(k) == "Q" and (told := self.t[k].fact) is not None:
            named = next((c.value for m in (group.conds, *group.meanings) for c in m if c.kind == "currency"), None)
            if named is not None:  # "Eligible USD activity totals 28600"
                yield from finish(k + 1, Measure("total", Value(told.amount, named, self.at(k), self.to(k + 1)), self.at(j), self.to(k + 1)))
        elif k := self.p(j, _TOTALED):
            for value, m in self.value(self.w(k, "just", "only", "a mere") or k):
                m = self.p(m, _IN_ALL) or m
                role = "average" if lead.average else "total"
                if lead.average and group.quant == "a":
                    group = replace(group, quant="bare", plural=True)
                yield from finish(m, Measure(role, value, self.at(j), self.to(m)))
        if k := self.w(j, "averaged", "average", "were on average", "had an average value of", "averaged out at"):
            for value, m in self.value(k):
                m = self.p(m, _PER_ONE) or m
                yield from finish(m, Measure("average", value, self.at(j), self.to(m)))
        if k := self.p(j, _RANGED):
            for low, m in self.value(k):
                if q := self.w(m, "to", "and", "up to", "through"):
                    for high, r in self.value(q):
                        yield from finish(r, Measure("range", (low, high), self.at(j), self.to(r)))
        if (k := self.w(j, "numbered", "were limited to", "was limited to", "came to only", "were just", "were only")) and (counted := self.number(k)):
            yield from finish(counted[1], Measure("count", counted[0], self.at(j), self.to(counted[1])))
        if k := self.w(j, "grew from", "rose from", "increased from", "climbed from", "fell from", "decreased from", "went from", "dropped from", "declined from"):
            for first, m in self.item(k):
                if q := self.w(m, "to"):
                    for last, r in self.item(q):
                        yield from finish(r, Measure("ends", (first, last, self._moved(j, k)), self.at(j), self.to(r)))
        if group.quant == "every" and (m := self.w(i_before := self.index_at(group.start), "each successive", "each subsequent", "each later", "every subsequent", "each new")) and i_before < m:
            for words, grows in _each(((("was larger than", "was bigger than", "was greater than", "was higher than", "exceeded"), True), (("was smaller than", "was lower than", "was less than"), False))):
                if (k := self.p(j, words)) and (q := self.w(k, "the last", "the previous one", "the one before", "the one before it", "the preceding one", "the last one", "the previous", "the prior one")):
                    yield from finish(q, Measure("trend", grows, self.at(j), self.to(q)))
        if k := self.w(j, "increased", "decreased", "grew", "rose", "declined", "fell"):
            grows = self.text(j) in ("increased", "grew", "rose")
            m = self.w(k, "in size", "in amount", "in value") or k
            if start := self.w(m, ", from", "from"):  # "increased in size, from $12,400 on March 6 to $18,750 on March 14 and $21,300 on March 28"
                for first, q in self.item(start):
                    steps = [first]
                    at = q
                    while r := self.w(at, "to", "and", ", then", ", and", ",", "and then"):
                        step = max(self.item(r), key=lambda x: x[1], default=None)
                        if step is None:
                            break
                        steps.append(step[0])
                        at = step[1]
                        said = [c.value.amount for item in steps for c in item if c.kind == "amount"]
                        if any((b <= a) if grows else (b >= a) for a, b in pairwise(said)):
                            break  # "increased from $4,500 to $4,000": the list is not in the order it claims
                        yield from finish(at, Measure("trend", grows, self.at(j), self.to(m)), None, Items(tuple(steps), self.at(start), self.to(at), True) if len(steps) > 2 else Items(tuple(steps), self.at(start), self.to(at)))
            if (q := self.w(m, "with every transaction", "with each transaction", "each time", "over time", "with each one", "with every one", "with each payment")) and (x := self.w(q, ", beginning at", ", starting at", ", from", "from", ", beginning with", ", starting with")):
                for first, y in self.item(x):
                    if z := self.w(y, "and ending at", "to", "and ending with", "and reaching", ", ending at"):
                        for last, r in self.item(z):
                            yield from ((replace(c, scope=c.scope + Bits(measures=(Measure("ends", (first, last, "up" if grows else "down"), self.at(x), self.to(r)),))), e) for c, e in finish(r, Measure("trend", grows, self.at(j), self.to(q))))
            if q := self.w(m, "each time", "over time", "with each one", "every time", "with every payment", "steadily", "over the period"):
                yield from finish(q, Measure("trend", grows, self.at(j), self.to(q)))
        for words, bound in _each((
            (("exceeded", "topped", "surpassed", "were over", "went over", "exceed"), "over"), (("did not exceed", "never exceeded", "stayed at or below"), "at_most"), (("fell below", "were kept below", "was kept below", "fell under", "stayed under", "stayed below", "remained under", "remained below"), "under"),
        )):
            k = self.p(j, words)
            q = (self.w(k, "the") or k) if k else 0
            if q and self.kind(q) == "M":
                for value, m in self.value(q):
                    m = self.p(m, _LIMIT) or m
                    limit = replace(value, bound=bound, start=self.at(j))
                    yield from finish(m, None, Cond("amount", limit, self.at(j), self.to(m)))
        for words, inflow in _each(((("took out", "pulled out", "paid out"), False), (("brought in", "took in", "added"), True))):
            if (k := self.p(j, words)) and not self.w(j, "added up"):
                for value, m in self.value(self.w(k, "a combined", "a total of", "a combined total of") or k):
                    yield from finish(self.w(m, "to the account", "to the balance") or m, Measure("total", value, self.at(j), self.to(m)), Cond("way", inflow, self.at(j), self.to(k)))
        if k := self.w(j, "moved", "brought", "carried", "took", "sent", "put", "transferred", "removed", "withdrew", "drew", "pulled", "drained", "contributed", "added", "deposited", "delivered", "paid"):
            k = self.w(k, "a combined", "a total of", "a combined total of", "a further", "another", "an additional") or k
            for value, m in self.value(k):
                m = self.w(m, "in cash", "in total", "in all") or m
                for words, way in _each(((("out of", "from", "away from"), False), (("into", "to", "in to"), True))):
                    if (r := self.p(m, words)) and (q := self.p(r, _HOME)):
                        yield from finish(q, Measure("total", value, self.at(j), self.to(m)), Cond("way", way, self.at(m), self.to(q)))
                for words, way in _each(((("out", "out of it"), False), (("in", "into it"), True))):
                    if q := self.p(m, words):
                        yield from finish(q, Measure("total", value, self.at(j), self.to(m)), Cond("way", way, self.at(m), self.to(q)))
        if k := self.p(j, _CARRIED_THE_NOTE):
            quoted = self._quoted(k)
            if quoted is not None:
                yield from finish(quoted[1], None, Cond("words", quoted[0], self.at(j), self.to(quoted[1])))
        for value, moved, m in self._leaves(j):
            after = Claim("balance", group.start, self.to(m), None, Bits((Cond("rel", Rel(0, 0, "row"), self.at(j), self.to(m)),)), value=value, other=moved)
            yield Claim("all", group.start, self.to(m), other=(Claim("rows", group.start, self.to(j), group), after)), m
        if group.quant == "only" and (k := self.w(j, "came from", "was from", "were from", "came in the form of", "consisted of")):
            for sources, m in self._group_list(k, done):
                yield Claim("same", group.start, self.to(m), group, other=sources), m
        if k := self.w(j, "consisted solely of", "consisted only of", "consisted entirely of", "consisted exclusively of", "were all", "were exclusively", "were solely", "were entirely"):
            for kindred, m in self.group(k, done):
                if kindred.quant == "bare" and not kindred.bits.measures and not kindred.bits.lists:
                    yield Claim("rows", group.start, self.to(m), replace(group, quant="every" if group.quant in ("bare", "the") else group.quant), Bits((*kindred.conds, *kindred.meanings[0]))), m
        if k := self.w(j, "consisted of", "comprised", "were made up of", "consisted entirely of", "consist of", "included", "was limited to", "were limited to", "was confined to", "were confined to", "amounted to just", "amounted to only", "came down to"):
            whole = self.text(j) != "included"
            for found, m in self.items(k, least=1):
                for bits, q in self.adjuncts(m, plural=group.plural, left=2):
                    yield Claim("rows", group.start, self.to(q), group, bits + Bits(lists=(Items(found, self.at(j), self.to(m), whole),))), q
            for other, m in self._group_list(k, done):
                if whole:
                    yield Claim("same", group.start, self.to(m), group, other=other), m
        for phrase, doing, k in self.verb(j, _HAPPENED):
            if phrase in ("left the account for", "left for"):
                for name, q in self.party(k):
                    for bits, m in self.adjuncts(q, plural=group.plural):
                        yield Claim("rows", group.start, self.to(m), group, replace(bits, conds=(Cond("to", name, self.at(j), self.to(q)), *bits.conds))), m
                continue
            for bits, m in self.adjuncts(k, plural=group.plural):
                if phrase in ("went", "came", "left") and not any(c.kind in ("to", "from", "at", "country", "rel", "one_of") for c in bits.conds) and not any(m.role in ("parties", "places") for m in bits.measures):
                    continue
                conds = self.settle(doing, None, bits, self.at(j), self.to(k)) if doing != "light" else bits.conds
                if phrase in ("went", "came", "left"):
                    conds = bits.conds
                if phrase == "followed" and not any(c.kind == "rel" and c.value.anchor is not None for c in bits.conds):  # "and a $9,600 deposit followed"
                    conds = (*bits.conds, Cond("order", "after", self.at(j), self.to(k)))
                if conds is not None:
                    yield Claim("rows", group.start, self.to(m), group, replace(bits, conds=conds)), m
        if k := self.w(j, "followed", "came after", "preceded", "came before"):  # "A $9,600 deposit followed the $28,500 wire"
            ahead = self.text(k - 1) in ("preceded", "before")
            for anchor, m in self._event(k):
                gone = Cond("rel", Rel(-36_500 if ahead else 0, 0 if ahead else 36_500, "order", anchor), self.at(j), self.to(m))
                for bits, q in self.adjuncts(m, plural=group.plural, left=2):
                    yield Claim("rows", group.start, self.to(q), group, replace(bits, conds=(gone, *bits.conds))), q
        if k := self.w(j, "was accompanied by", "were accompanied by", "came with", "were each accompanied by"):
            for beside, m in self.group(k, done):
                yield Claim("followed", group.start, self.to(m), group, value=Rel(0, 0, "day"), other=beside), m
        for words in (("was preceded by", "were preceded by", "was each preceded by", "were each preceded by", "were all preceded by"),):
            if k := self.p(j, words):
                for earlier, m in self.group(k, done):
                    rel = next((c for c in earlier.conds if c.kind == "rel" and c.value.anchor is None), None)
                    kept = replace(earlier, conds=tuple(c for c in earlier.conds if c is not rel))
                    if rel is not None and rel.value.unit == "day":
                        yield Claim("followed", group.start, self.to(m), group, value=Rel(-abs(rel.value.high), -abs(rel.value.low), "day"), other=kept), m
                    for bits, q in self.when(m):
                        if len(bits.conds) == 1 and bits.conds[0].kind == "rel" and bits.conds[0].value.anchor is None and bits.conds[0].value.unit == "day" and not bits.measures:
                            span = bits.conds[0].value
                            yield Claim("followed", group.start, self.to(q), group, value=Rel(-max(abs(span.low), abs(span.high)), -min(abs(span.low), abs(span.high)), "day"), other=earlier), q
        followed: list[tuple[int, Cond | None]] = [(self.w(j, "were followed by", "was followed by", "were each followed by", "were both followed by", "were all followed by"), None)]
        if k := self.w(j, "were followed ,", "was followed ,", "were followed", "was followed", "were each followed"):  # "was followed two days later by"
            followed += [(q, bits.conds[0]) for bits, m in self.when(k) if len(bits.conds) == 1 and bits.conds[0].kind in ("rel", "day") and (q := self.w(m, "by", ", by"))]
        for k, gap in followed:
            for later, m in (*self.group(k, done), *self.mass(k)) if k and gap is None else ():  # "Five cash deposits were followed by three wires"
                if not any(c.kind == "rel" for c in later.conds):
                    yield Claim("then", group.start, self.to(m), group, other=later), m
            for later, m in self.group(k, done) if k else ():
                if gap is not None and gap.kind == "day":
                    yield Claim("followed", group.start, self.to(m), group, value=Rel(0, 31, "day"), other=replace(later, conds=(*later.conds, gap))), m
                    continue
                rel = gap or next((c for c in later.conds if c.kind == "rel" and c.value.anchor is None), None)
                if rel is None and any(c.kind == "day" for c in later.conds):
                    yield Claim("followed", group.start, self.to(m), group, value=Rel(0, 31, "day"), other=later), m
                if rel is not None:
                    yield Claim("followed", group.start, self.to(m), group, value=rel.value, other=replace(later, conds=tuple(c for c in later.conds if c is not rel))), m
        if k := self.w(j, "were spread across", "was spread across", "were spread over", "were split between", "were split among", "were distributed across"):
            if (spread := self.number(k)) and (noun := self.p(self.w(spread[1], "different", "separate") or spread[1], _PLACES)):
                listed, m = self._names_after(noun, place=True)
                yield Claim("rows", group.start, self.to(m), group, Bits(measures=(Measure("places", (spread[0], "at", listed), self.at(j), self.to(m)),))), m

    def _leaves(self, j: int) -> Iterator[tuple[Value, str, int]]:
        """ "and left a balance of $6,021.57", "brought the balance down to", "left the account overdrawn by $420.75"."""
        if k := self.w(j, "left the account overdrawn by", "left the balance overdrawn by", "overdrew the account by", "left it overdrawn by", "put the account overdrawn by", "leaving the account overdrawn by", "leaving it overdrawn by", "which left the account overdrawn by", "and left the account overdrawn by"):
            for value, m in self.value(k):
                yield replace(value, amount=-value.amount), "down", m
        if k := self.w(j, "took the balance to", "brought the balance to", "pushed the balance to", "drove the balance to", "taking the balance to", "bringing the balance to", "pushing the balance to", "moved the balance to", "left the balance at", "leaving the balance at", "left a balance of", "leaving a balance of"):
            if self.w(k, "negative", "minus", "-", "a negative"):
                for value, m in self._signed(k):
                    yield value, "", m
        if k := self.w(j, "left a balance of", "left the account with a balance of", "left the account with", "left a closing balance of", "left a final balance of", "took the balance to", "lowered the balance to", "raised the balance to", "drew the balance down to", "cut the balance to", "brought the balance up to", "restored the balance to", "left the balance standing at", "left just", "left an account balance of", "brought the balance to", "brought the balance down to",
                       "reduced the balance to", "left the balance at", "reduced the account balance to", "brought the account's balance to", "which left a balance of", "left only", "brought the account balance to", "left the account balance at", "dropped the balance to"):
            for value, m in self.value(k):
                yield value, self._moved(j, k), self.w(m, "in the account", "remaining") or m

    def _said_of_money(self, value: Value, i: int, lead: Bits, first: int, *, total: bool) -> Iterator[tuple[Claim, int]]:
        """ "$28,500 was wired to Delmar Imports SA", "$9,800 in cash was deposited at Elmwood"."""
        start = self.at(first)
        for before, j in self.adjuncts(i, left=3):
            be = self.p(j, _BE)
            for _, (doing, method), k in self.verb(be, _PARTICIPLES) if be else ():
                for group, m in self._in_payments(k) if doing != "light" else ():
                    for bits, q in self.adjuncts(m, left=3):
                        conds = self.settle(doing, method, before + bits, self.at(be), self.to(k))
                        if conds is not None:
                            yield Claim("rows", start, self.to(q), self._framed(group, lead), replace(before + bits, conds=conds, measures=(*before.measures, *bits.measures, Measure("total", value, value.start, value.end)))), q
            for k, table in ((be or (j if j > i or self.p(j, tuple(_PARTICIPLES)) else 0), _PARTICIPLES), (j, None)):
                if table is not None and k:
                    k, order = self.in_turn(k)
                    for _, (doing, method), m in self.verb(k, table):
                        for bits, q in self.adjuncts(m):
                            conds = self.settle(doing, method, bits, self.at(k), self.to(m))
                            if conds is not None and (be or self.is_end(q)):
                                yield Claim("money", start, self.to(q), None, lead + before + replace(bits, conds=(*conds, *order)), value=(value, total)), q
                elif table is None:
                    k, order = self.in_turn(j, "had", "has", "have")
                    for phrase, doing, m in self.verb(k, _HAPPENED):
                        if doing != "light":
                            for bits, q in self.adjuncts(m):
                                if phrase in ("went", "came", "left"):
                                    conds = bits.conds
                                    if not conds:
                                        continue
                                else:
                                    conds = self.settle(doing, None, bits, self.at(k), self.to(m)) or ()
                                yield Claim("money", start, self.to(q), None, lead + before + replace(bits, conds=(*conds, *order)), value=(value, total)), q

    def _said_of_place(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "Eastgate saw three of the cash deposits", "Harbor Point, branch 031, took in two of the currency deposits"."""
        j = self.w(i, "the") or i
        token = self.t[j] if j < self.n else None
        if token is None or token.kind != "N" or token.name is None or not token.name.place:
            return
        k = self.p(j + 1, _PLACE_NOUNS) or j + 1
        called = self._place_noun(j + 1, k)
        if (q := self.w(k, ", branch", "( branch", "branch")) and (coded := self.number(q)):
            k = self.w(coded[1], ",", ")") or coded[1]
        if (m := self.w(k, "took in", "received", "saw", "accounted for", "had", "handled", "took", "accepted")) and (q := self.w(m, "more of the", "more", "the most of the", "the largest share of the", "the greatest share of the")) and self.text(q) in _MASS:
            label, meanings = _MASS[self.text(q)]
            where = Cond("at", token.name, token.start, self.to(m))
            taken = Group(self.at(i), self.to(q + 1), "mass", conds=(where, *called, Cond("way", True, self.at(k), self.to(m))), meanings=meanings, label=label, head=(self.at(q), self.to(q + 1)), det=(self.at(m), self.to(q)), mass=True)
            for bits, r in self.worth(self.w(q + 1, "deposited", "deposits") or q + 1, apart=True) if "more" in self.words(m, q) else ((Bits(measures=(Measure("leads", "at", self.at(m), self.to(q + 1)),)), q + 1),):
                if [x.role for x in bits.measures] == ["leads"]:
                    first = Claim("rows", self.at(i), self.to(r), self._framed(taken, lead), bits)
                    yield first, r
                    if x := self.w(r, ", with", ":", ", accounting for", ", taking in", ", receiving", "with"):
                        for group, q2 in self.group(x, (*done, first)):
                            for more, r2 in self.adjuncts(q2, plural=group.plural):
                                yield Claim("all", self.at(i), self.to(r2), other=(first, Claim("rows", self.at(x), self.to(r2), self._framed(group, lead), replace(more, conds=(where, *called, *more.conds))))), r2
        if m := self.w(k, "was used", "was visited"):
            m = self.w(m, "only", "just") or m
            told = self.number(m)
            many = next(((n, j) for words, n in _TIMES if (j := self.p(m, words))), None) or ((told[0], q) if told is not None and (q := self.w(told[1], "times", "separate times")) else None)
            if many is not None:
                here = (Cond("at", token.name, token.start, self.to(m)), *called)
                visits = Claim("rows", self.at(i), self.to(many[1]), self._framed(Group(self.at(i), self.to(many[1]), "count", many[0], conds=here, head=(self.at(k), self.to(many[1])), det=(self.at(m), self.to(many[1]))), lead))
                yield visits, many[1]
                if x := self.w(many[1], ", for", "for", ":", ","):
                    for group, q2 in self.group(x, (*done, visits)):
                        yield Claim("all", self.at(i), self.to(q2), other=(visits, Claim("rows", self.at(x), self.to(q2), self._framed(group, lead), Bits(here)))), q2
        if m := self.w(k, "saw", "received", "took in", "handled", "accounted for", "had", "processed", "accepted", "was used for", "took", "recorded"):
            for group, q in self.group(m, done):
                for bits, r in self.adjuncts(q, plural=group.plural):
                    where = Cond("at", token.name, token.start, self.to(m))
                    yield Claim("rows", self.at(i), self.to(r), self._framed(group, lead), replace(bits, conds=(where, *called, *bits.conds))), r

    def _said_of_party(self, name: Name, i: int, done: Sequence[Claim], lead: Bits, first: int) -> Iterator[tuple[Claim, int]]:
        """ "Rosalind Fenwick sent two wires", "Delmar Imports SA was paid three times", "the customer deposited $9,500 in cash"."""
        start = self.at(first)
        if (j := self.w(i, ",")) and name.key != HOME:
            for bits, k in self._country(j, "party"):
                if m := self.w(k, ","):
                    where = Claim("located", start, self.to(k), other=(name, bits.conds[-1]))
                    for claim, q in self._said_of_party(name, m, done, lead, first):
                        yield Claim("all", start, self.to(q), claim.group, other=(where, claim)), q
        if (j := self.w(i, ", a", ", an")) and name.key != HOME and self.kind(j) == "C" and (fact := self.t[j].fact) is not None:
            if (k := self.w(j + 1, "entity", "company", "business", "corporation", "firm", "individual", "resident", "person", "national")) and (m := self.w(k, ",")):
                where = Claim("located", start, self.to(k), other=(name, Cond("country", ((fact.word,), "party", False), self.at(j), self.to(j + 1)), *((self.text(k - 1),) if self.text(k - 1) in ("company", "business", "corporation", "firm", "individual", "person") else ())))
                for claim, q in self._said_of_party(name, m, done, lead, first):
                    yield Claim("all", start, self.to(q), claim.group, other=(where, claim)), q
        if name.key != HOME and (at := self.w(i, "of", "in", "based in", "located in")) and self.kind(at) == "C" and (fact := self.t[at].fact) is not None:  # "Belisar Shipping SA in Panama received"
            where = Claim("located", start, self.to(at + 1), other=(name, Cond("country", ((fact.word,), "party", False), self.at(i), self.to(at + 1))))
            for claim, q in self._said_of_party(name, at + 1, done, lead, first):
                yield Claim("all", start, self.to(q), claim.group, other=(where, claim)), q
        if (j := self.w(i, ", who", ", which")) and first == i - 1:
            for aside, k in self._said_of_party(name, j, done, Bits(), first):
                if m := self.w(k, ","):
                    for main, q in self._said_of_party(name, m, (*done, aside), lead, first):
                        yield Claim("all", start, self.to(q), other=(aside, main)), q
        if name.key == HOME and (j := self.w(i, "used", "visited", "made use of")) and (told_places := self.number(self.w(j, "just", "only") or j)) and (noun := self.p(self.w(told_places[1], "different", "separate", "of the bank's") or told_places[1], _PLACES)):
            listed, m = self._names_after(noun, place=True)  # "used two branches, Linden Ave and Pier Road, to deposit cash"
            m = self.w(m, ",") or m
            for words, kinds, way in _each(((("to deposit cash", "for cash deposits", "for the cash deposits", "to make cash deposits", "to make the cash deposits", "for its cash deposits", "for depositing cash", "to deposit the cash", "to make the deposits"), CASH_KINDS, True), (("to withdraw cash", "for cash withdrawals", "to make cash withdrawals"), CASH_KINDS, False))):
                if q := self.p(m, words):
                    cash = Group(start, self.to(q), "bare", conds=(Cond("way", way, self.at(m), self.to(q)), Cond("method", kinds, self.at(m), self.to(q))), label="cash deposit" if way else "cash withdrawal", head=(self.at(m), self.to(q)))
                    yield Claim("rows", start, self.to(q), self._framed(cash, lead), Bits(measures=(Measure("places", (told_places[0], "at", listed), self.at(i), self.to(m)),))), q
        be = self.p(i, _BE)
        if be:
            for bits, k in self._country(be, "party"):
                yield Claim("located", start, self.to(k), other=(name, bits.conds[-1])), k
            if (k := self.w(be, "a", "an")) and self.kind(k) == "C" and (m := self.w(k + 1, "business", "company", "corporation", "firm", "individual", "person")):
                fact = self.t[k].fact
                assert fact is not None
                yield Claim("located", start, self.to(m), other=(name, Cond("country", ((fact.word,), "party", False), self.at(k), self.to(k + 1)), self.text(m - 1))), m
            for words, side in _each((
                (("the recipient of", "the beneficiary of", "the payee of", "the receiver of", "the payee on", "the recipient on", "the beneficiary on", "the payee for"), "to"), (("the sender of", "the source of", "the originator of", "the payer of", "the maker of", "the drawer of", "the originator on"), "from"),
            )):
                if k := self.p(be, words):
                    yield from self._objects(k, (Cond(side, name, start, self.to(k)),), done, lead, start)
            for words, side in _each(((("recipient", "beneficiary", "payee", "receiver"), "to"), (("sender", "source", "originator", "payer", "remitter", "contributor", "funder"), "from"))):
                own = (self.p(be, _HOME) if self.home_known else 0) or self.w(be, "its", "their", "his", "her")
                if (k := self.w(self.w(own, "'s") or own, "largest", "biggest", "main", "primary", "principal", "largest single", "single largest") if own else self.w(be, "the largest", "the biggest", "the single largest", "the main", "the primary", "the principal", "the largest single")) and (m := self.p(k, words)):
                    m = self.w(m, "of funds", "of money", "of all funds", "of the funds", "of payments", "of wires", "of incoming funds", "of outgoing funds", "of outgoing wires", "of incoming wires", "of credits", "of transfers") or m
                    by_wire = (Cond("method", frozenset({"wire"}), self.at(k), self.to(m)),) if self.text(m - 1) == "wires" else ()
                    if holder := self.w(m, "to"):
                        m = next((q for whose, q in self.party(holder) if whose.key == HOME), m)
                    taken = Group(start, self.to(m), "mass", conds=(Cond(side, name, start, self.to(m)), *by_wire), meanings=((),), label="payment", head=(self.at(be), self.to(m)), mass=True)
                    lead_claim = Claim("rows", start, self.to(m), self._framed(taken, lead), Bits(measures=(Measure("leads", side, start, self.to(m)),)))
                    yield lead_claim, m
                    if x := self.w(m, "at", "with", ", at", ", with", ", receiving", ", collecting", ", taking in", ", having received", ", sending", ", contributing", ", having sent"):
                        if (sends := self.text(x - 1) in ("sending", "contributing", "sent")) or self.text(x - 1) in ("receiving", "collecting", "in", "received"):
                            if sends == (side == "to"):
                                continue
                        for value, q in self.value(self.w(x, "a total of") or x):
                            for bits, r in self.adjuncts(q, left=2):
                                yield replace(lead_claim, end=self.to(r), scope=lead_claim.scope + bits + Bits(measures=(Measure("total", value, self.at(m), self.to(q)),))), r
            if (k := self.w(be, "the only", "the sole")) and (m := self.p(k, (*_PERSON, "one", "individual", "business"))) and (r := self.w(m, "to whom", "from whom", "who", "that", "which")):
                kind = tuple(replace(c, value=(c.value[0], "")) for c in self._party_noun(k, m, ""))
                for bits, q in ((b, x) for whose, n in self.party(r) if whose.key == HOME for _, (acting, by), x0 in self.verb(self.in_turn(n, "had")[0], _ACTIVE) if acting in ("in", "out") and self.text(r - 1) == "whom"
                                for b, x in ((Bits((Cond("method", frozenset({by}), self.at(n), self.to(x0)),) if by else ()), self.w(x0, "money", "funds", "payments", "any money") or x0),)):
                    side = "to" if self.text(r - 2) == "to" else "from"
                    yield Claim("only_party", start, self.to(q), None, lead + bits + Bits(kind), value=side, other=name), q
                for _, (acting, by), x0 in self.verb(r, _ACTIVE) if self.text(r - 1) in ("who", "that", "which") else ():
                    if acting in ("in", "out"):
                        for x1 in {self.w(x0, "money", "funds", "payments", "any money") or x0}:
                            yield Claim("only_party", start, self.to(x1), None, lead + Bits((*kind, *((Cond("method", frozenset({by}), self.at(r), self.to(x0)),) if by else ()))), value="from" if acting == "out" else "to", other=name), x1
            if k := self.w(be, "the only", "the sole", "the only domestic", "the only foreign", "the only international", "the only other"):
                crossing = self.text(k - 1)
                if crossing == "other":
                    k = 0
                for noun, side in _each(((("payee", "recipient", "beneficiary", "receiver"), "to"), (("sender", "payer", "originator", "remitter", "source of funds", "source of incoming funds", "source of money", "source"), "from"))) if k else ():
                    if m := self.p(k, noun):
                        if holder := self.w(m, "of", "of the", "on the", "of any"):
                            for some, q in self.group(holder, done) if crossing not in ("domestic", "foreign", "international") else ():  # "the only beneficiary of outgoing wires"
                                if some.quant in ("bare", "the") and some.number is None and not some.pick and not some.bits.measures and not some.bits.lists:
                                    yield Claim("only_party", start, self.to(q), None, lead + Bits((*some.conds, *some.meanings[0])), value=side, other=name), q
                            m = next((q for whose, q in self.party(holder) if whose.key == HOME), 0)
                        for bits, q in self.adjuncts(m, left=3) if m else ():
                            sided = tuple(replace(c, value=(c.value[0], side, c.value[2])) if c.kind == "country" else c for c in bits.conds) + (
                                (Cond("cross", crossing != "domestic", self.at(be), self.to(k)),) if crossing in ("domestic", "foreign", "international") else ())
                            yield Claim("only_party", start, self.to(q), None, lead + replace(bits, conds=sided), value=side, other=name), q
            if name.key == HOME and (k := self.w(be, "charged", "assessed", "billed", "debited")):  # "the account was charged three wire fees totaling $120"
                yield from self._objects(k, (Cond("way", False, start, self.to(k)),), done, lead, start)
            for phrase in ("sent", "wired", "paid", "transferred", "remitted", "credited"):
                if k := self.p(be, (phrase,)):
                    who = (Cond("to", name, start, self.to(k)), *((Cond("method", frozenset({"wire"}), self.at(be), self.to(k)),) if phrase == "wired" else ()))
                    yield from self._objects(k, who, done, lead, start)
        not_done = self.w(i, "did not", "never")
        table = _BASE_FORMS if not_done and self.text(i) == "did" else _ACTIVE
        j, order = self.in_turn(not_done or i, "had", "had also", "had already")
        if k := self.w(j, "went on to"):
            table, order, j = _BASE_FORMS, (*order, Cond("order", "after", self.at(j), self.to(k))), k
        verbs = [*self.verb(j, table)]
        if not verbs and not_done == 0 and (own := self.w(i, "had", "has", "shows", "showed", "contained")):  # "The account had no cash deposits"
            verbs = [("had", ("light", None), own)]
        for _, (doing, method), k in verbs:
            conds: list[Cond] = []
            if doing == "back":  # it only gives back what it was sent before
                conds.append(Cond("given_back", None, self.at(j), self.to(k)))
                doing = "out"
            if doing in ("out", "in"):
                conds.append(Cond("from" if doing == "out" else "to", name, start, self.to(k)))
            elif name.key != HOME and doing != "light":
                continue
            elif doing != "light":
                conds.append(Cond("way", doing == "deposit", start, self.to(k)))
            elif name.key != HOME:
                conds.append(Cond("from", name, start, self.to(k)))
            elif first < i and self.kind(i - 1) == "N":
                conds.append(Cond("party", name, start, self.to(k)))  # "Mr. Smith made 28 cash deposits": his own
            if method:
                conds.append(Cond("method", frozenset({method}), self.at(j), self.to(k)))
            conds += order
            if not_done:
                for group, m in self.group(k, done):
                    if group.quant in ("any", "a"):
                        for bits, q in self.adjuncts(m):
                            yield Claim("rows", start, self.to(q), self._framed(replace(group, quant="no"), lead), replace(bits, conds=(*conds, *bits.conds))), q
                for group, m in self.mass(k):
                    yield Claim("rows", start, self.to(m), self._framed(replace(group, quant="no"), lead), Bits(tuple(conds))), m
                continue
            yield from self._objects(k, tuple(conds), done, lead, start, light=doing == "light")

    def _objects(self, i: int, who: tuple[Cond, ...], done: Sequence[Claim], lead: Bits, start: int, *, light: bool = False) -> Iterator[tuple[Claim, int]]:
        """What was sent or received: a set, several sets, one amount, or several."""
        for several, j in self._group_list(i, done):
            if len(several) > 1 and all(g.quant in ("a", "count") for g in several) and self.text(i) not in ("only", "just", "solely", "nothing"):  # "received two ACH credits, one Zelle payment and one wire"
                sets = tuple(Claim("rows", g.start, g.end, self._framed(g, lead), Bits(who)) for g in several)
                yield Claim("all", start, self.to(j), other=sets), j
        for group, j in self.group(i, done):
            for bits, k in self.adjuncts(j, plural=group.plural):
                yield Claim("rows", start, self.to(k), self._framed(group, lead), replace(bits, conds=(*who, *bits.conds))), k
        for name, j in self.party(i) if not light else ():
            if not any(c.kind == "to" for c in who):
                yield from self._objects(j, (*who, Cond("to", name, self.at(i), self.to(j))), done, lead, start)
            for bits, k in self.adjuncts(j, left=3):
                if bits.measures or bits.conds:
                    group = Group(self.at(i), self.to(j), "bare", label="payment", head=(self.at(i), self.to(j)))
                    yield Claim("rows", start, self.to(k), self._framed(group, lead), replace(bits, conds=(*who, Cond("to", name, self.at(i), self.to(j)), *bits.conds))), k
        summed = 0 if light else self.w(i, "a total of", "a combined total of", "a combined", "an aggregate of", "an aggregate total of", "a total amount of")
        said_at = self.at(i)
        i = summed or i if light else summed or self.w(i, "a further", "an additional", "another") or i
        for before, j in self.adjuncts(i, left=2) if not light else ():
            for value, k in self.value(j):
                whole_sum = replace(value, start=said_at) if summed else value
                if (m := self.w(k, "in", "worth of", "in total in")) and not value.bound:  # "paid $175.00 in wire fees"
                    for group, q in self.group(m, done):
                        if group.quant == "bare" and group.label != "transaction" and not group.bits.measures and not group.bits.lists:
                            for bits, r in self.adjuncts(q, left=3):
                                yield Claim("rows", start, self.to(r), self._framed(replace(group, plural=False, mass=True), lead), before + replace(bits, conds=(*who, *bits.conds), measures=(*bits.measures, Measure("total", whole_sum, whole_sum.start, value.end)))), r
                for bits, m in self.adjuncts(k):
                    yield Claim("money", start, self.to(m), None, lead + before + replace(bits, conds=(*who, *bits.conds)), value=(whole_sum, bool(summed))), m
                    for group, q in self._in_payments(m):
                        more = before + bits
                        total = Measure("total", value, value.start, value.end)
                        yield Claim("rows", start, self.to(q), self._framed(group, lead), replace(more, conds=(*who, *more.conds), measures=(*more.measures, total))), q
            for sums, k in self.values(j):  # "received $2,500, $3,000 and $2,800 on February 5, 12 and 25, respectively"
                for days, m in self.days(self.w(k, "on") or self.n):
                    dated = [self._day_cond(self.t.index(d)) for d in days]
                    if len(sums) == len(dated) and all(c is not None for c in dated):
                        pairs = tuple((Cond("amount", v, v.start, v.end), c) for v, c in zip(sums, dated, strict=True) if c is not None)
                        q = self.w(m, ", respectively", "respectively") or m
                        yield Claim("rows", start, self.to(q), self._framed(Group(self.at(i), self.to(k), "bare", label="transaction", head=(self.at(j), self.to(k))), lead), before + Bits(who, lists=(Items(pairs, self.at(j), self.to(q)),))), q
            for found, k in self.items(j):
                if all(any(c.kind in ("amount", "same_as_before") for c in item) for item in found):
                    for bits, m in self.adjuncts(k):
                        group = Group(self.at(i), self.to(k), "bare", conds=(), label="transaction", head=(self.at(j), self.to(k)))
                        more = Bits(before.conds, before.measures, before.lists) + bits + Bits(lists=(Items(found, self.at(j), self.to(k)),))
                        yield Claim("rows", start, self.to(m), self._framed(group, lead), replace(more, conds=(*who, *more.conds))), m
        repeated: list[tuple[Cond, ...]] = []
        at = i
        while (one := next(((v, j) for v, j in self.value(at) if not v.bound), None)) is not None:
            told = self.number(one[1])
            many = next(((n, j) for words, n in _TIMES if (j := self.p(one[1], words))), None) or ((told[0], q) if told is not None and (q := self.w(told[1], "times", "separate times")) else None)
            if many is None:
                break
            repeated += [(Cond("amount", one[0], one[0].start, self.to(many[1])),)] * min(many[0], 50)
            at = many[1]
            group = Group(self.at(i), self.to(at), "bare", label="payment", head=(self.at(i), self.to(at)))
            if len(repeated) > many[0]:
                for bits, k in self.adjuncts(at, left=3):
                    yield Claim("rows", start, self.to(k), self._framed(group, lead), replace(bits, conds=(*who, *bits.conds), lists=(*bits.lists, Items(tuple(repeated), self.at(i), self.to(at), True)))), k
            at = self.w(at, "and", ", and", ",") or self.n
        often = [(n, j) for words, n in _TIMES if (j := self.p(i, words))]
        if (found_number := self.number(i)) and (j := self.w(found_number[1], "times", "separate times")):
            often.append((found_number[0], j))
        for size, j in often:
            group = Group(self.at(i), self.to(j), "count", size, label="payment", head=(self.at(i), self.to(j)))
            for bits, k in self.adjuncts(j):
                yield Claim("rows", start, self.to(k), self._framed(group, lead), replace(bits, conds=(*who, *bits.conds))), k
        if (j := self.w(i, "cash", "funds", "money")) and (k := self.w(j, "in", "out") or j):  # "deposited cash five times and wired money out three times"
            told = self.number(k)
            many = next(((n, q) for words, n in _TIMES if (q := self.p(k, words))), None) or ((told[0], q) if told is not None and (q := self.w(told[1], "times", "separate times")) else None)
            if many is not None:
                counted = Group(self.at(i), self.to(many[1]), "count", many[0], meanings=_MASS[self.text(i)][1], label="payment" if self.text(i) != "cash" else "cash transaction", head=(self.at(i), self.to(many[1])))
                for bits, m in self.adjuncts(many[1]):
                    yield Claim("rows", start, self.to(m), self._framed(counted, lead), replace(bits, conds=(*who, *bits.conds))), m
        if j := self.w(i, "cash", "funds", "money"):
            group = Group(self.at(i), self.to(j), "mass", meanings=_MASS[self.text(i)][1], label=_MASS[self.text(i)][0], head=(self.at(i), self.to(j)))
            for bits, k in self.adjuncts(j):
                yield Claim("rows", start, self.to(k), self._framed(group, lead), replace(bits, conds=(*who, *bits.conds))), k

    def _in_payments(self, i: int) -> Iterator[tuple[Group, int]]:
        """ "$29,500 in five wires"."""
        if j := self.w(i, "in", "through", "via", "across", "by", "using", "over", "in the form of", "over the course of", "by means of"):
            for group, k in self.group(j, ()):
                if group.quant == "count" or (group.quant == "a" and group.label != "transaction"):
                    yield replace(group, det=(self.at(i), max(group.det[1], self.to(j)))), k

    def _next_ones(self, i: int) -> tuple[int, int] | None:
        """ "the two that followed", "the next one", "the following three"."""
        if j := self.w(i, "the next one", "the following one", "the second one", "the next", "the one that followed", "the one after that"):
            if self.number(j) is None:
                return 1, j
        if (j := self.w(i, "the next", "the following", "the")) and (told := self.number(j)) is not None:
            if self.words(i, j) != "the":
                return told[0], told[1]
            if k := self.w(told[1], "that followed", "which followed", "that came after", "after that", "following it"):
                return told[0], k
        return None

    def _carried_on(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """The second half of "ranged from $4,300 to $9,900 and were spread across three branches"."""
        before = done[-1]
        if before.group is not None and before.group.quant not in ("no",):
            subject = replace(before.group, bits=Bits())
            if before.group.quant in ("count", "bare", "a") and before.scope.conds:
                subject = replace(subject, conds=(*subject.conds, *before.scope.conds))
            if be := self.p(i, _BE):
                yield from self._after_be(self._framed(subject, lead), be, done, lead, i)
            yield from self._active(self._framed(subject, lead), i, done, lead)
        acting = next((c.actor for c in reversed(done) if c.actor is not None), None)
        if acting is not None:
            yield from self._said_of_party(acting, i, done, lead, i)
            if j := self.w(i, *_ING_FORMS):
                doing, method = _ING_FORMS[self.text(i)]
                if doing in ("out", "in"):
                    who = (Cond("from" if doing == "out" else "to", acting, self.at(i), self.to(j)), *((Cond("method", frozenset({method}), self.at(i), self.to(j)),) if method else ()))
                    yield from self._objects(j, who, done, lead, self.at(i))
        if before.group is not None and (j := self.w(i, "the")):  # "... and the last at 12:00 UTC", "... and the smallest $400": the verb is left out
            for pick, words in _each((("largest", _LARGEST), ("smallest", _SMALLEST), ("first", _FIRST), ("last", _LAST))):
                if k := self.p(j, words):
                    other_end = replace(before.group, start=self.at(i), pick=pick, number=None, quant="the", plural=False, bits=Bits(), conds=tuple(c for c in before.group.conds if c.kind != "day" or not lead.conds), det=(self.at(i), self.to(k)))
                    for value, m in self.value(k):
                        for bits, q in self.adjuncts(m, plural=False):
                            yield Claim("rows", self.at(i), self.to(q), self._framed(other_end, lead), bits + Bits(measures=(Measure("each", value, value.start, value.end),))), q
                    for bits, m in self.adjuncts(k, plural=False):
                        if bits.conds and not bits.measures and not bits.lists:
                            yield Claim("rows", self.at(i), self.to(m), self._framed(other_end, lead), bits), m
        if before.group is not None and (j := self.w(i, "all of which", "each of which", "both of which", "all of them", "each of them", "both of them", "all of it", "all of these", "each one", "every one of them", "every one", "each of these", "all")):
            subject = replace(before.group, bits=Bits(), quant="every", number=2 if self.text(i) == "both" else None, conds=(*before.group.conds, *before.scope.conds))
            if be := self.p(j, _BE):
                yield from self._after_be(self._framed(subject, lead), be, done, lead, i)
            yield from self._active(self._framed(subject, lead), j, done, lead)
        if before.group is not None and before.group.quant == "count" and before.group.whole is not None:  # "Eight of the nine ranged ..., while the remaining one was for $4,700"
            for words, size in _each(((("the remaining one", "the other one", "the other", "the ninth", "the last one", "the remaining deposit", "the remaining wire", "the remaining withdrawal", "the remaining payment", "the remaining check", "the remaining transfer", "the remaining transaction",
                                        "the one remaining", "the exception", "the one exception", "the sole exception"), 1), (("the rest", "the others", "the remainder", "the remaining deposits", "the remaining wires", "the remaining withdrawals", "the remaining payments", "the remaining checks", "the remaining transfers"), None))):
                if j := self.p(i, words):
                    left = replace(before.group, start=self.at(i), quant="rest", number=size, whole=None, bits=Bits(), det=(self.at(i), self.to(j)), plural=size != 1)
                    if be := self.p(j, _BE):
                        yield from self._after_be(self._framed(left, lead), be, done, lead, i)
                    yield from self._active(self._framed(left, lead), j, done, lead)
            if (told := self.number(self.w(i, "the remaining", "the other") or i)) and self.w(i, "the remaining", "the other"):
                left = replace(before.group, start=self.at(i), quant="rest", number=told[0], whole=None, bits=Bits(), det=(self.at(i), self.to(told[1])), plural=told[0] > 1)
                if be := self.p(told[1], _BE):
                    yield from self._after_be(self._framed(left, lead), be, done, lead, i)
                yield from self._active(self._framed(left, lead), told[1], done, lead)
        if before.group is not None and i and self.text(i - 1) in (",", "and", "while") and (j := self.w(i, "compared with", "compared to", "against", "versus", "as compared with", "as compared to", "up from", "down from", "as against", "in contrast to")):
            for value, k in self.value(j):  # "Debits in March came to $44,738.64, compared with $6,743.18 in February"
                for bits, m in self.when(k):
                    if len(bits.conds) == 1 and bits.conds[0].kind == "day" and not bits.measures and not bits.lists:
                        kept = tuple(c for c in before.group.conds if c.kind != "day")
                        yield Claim("rows", self.at(i), self.to(m), replace(before.group, start=self.at(i), quant="bare", number=None, conds=kept, bits=Bits(), plural=True), Bits((*(c for c in before.scope.conds if c.kind != "day"), *bits.conds), (Measure("total", value, self.at(i), value.end),))), m
                if q := self.w(k, "in", "of", "worth of"):  # "wires totaled $64,500, compared with $47,150 in cash deposits"
                    for other, m in (*self.mass(q), *self.group(q, done)):
                        if other.quant in ("bare", "mass", "the", "whole") and not value.bound and other.number is None and not other.pick and not other.bits.measures and not other.bits.lists:
                            yield Claim("rows", self.at(i), self.to(m), replace(self._framed(other, lead), quant="bare", plural=False), Bits(measures=(Measure("total", value, self.at(i), value.end),))), m
            for other, k in (*self.mass(j), *self.group(j, done)):
                if other.quant in ("bare", "mass", "the", "whole", "every") and any(m2.role == "total" for m2 in other.bits.measures):
                    yield Claim("rows", self.at(i), self.to(k), replace(self._framed(other, lead), quant="bare"), Bits()), k
        if before.form in ("balance", "extreme_balance", "balance_move"):
            j = self.w(i, "it", "the balance", "the account") or i
            j = self.w(j, "had", "has") or j
            moves = _each(((("fallen to", "fell to", "dropped to", "been reduced to", "was reduced to", "declined to", "decreased to", "was down to", "dwindled to", "sunk to"), "", "down"), (("risen to", "rose to", "climbed to", "increased to", "recovered to", "grown to", "grew to", "rebounded to"), "", "up"),
                           (("fallen below", "fell below", "dropped below", "fallen under", "dropped under"), "under", "down"), (("risen above", "rose above", "climbed above", "exceeded"), "over", "up"), (("stood at", "was", "been", "remained at"), "", "")))
            for words, bound, way in moves:
                if k := self.p(j, words):
                    for value, m in self._signed(k):
                        for bits, q in self.adjuncts(m, left=2):
                            if any(c.kind in ("rel", "day") for c in (*lead.conds, *bits.conds)):
                                yield Claim("balance", self.at(i), self.to(q), None, lead + bits, value=replace(value, bound=bound or value.bound), other=way), q
        if before.group is not None and before.group.quant in ("count", "bare", "the") and (told := self.number(i)) is not None:  # "Four took place at Meridian Mall and four at Fairground"
            k = self.w(told[1], "of them", "of these", "more") or told[1]
            for bits, m in ((b, q) for source in (self.who, self.how, self.when, self.participle) for b, q in source(k)):
                if bits.conds and not bits.measures and not bits.lists:
                    bits = Bits(tuple(replace(c, kind="from") if c.kind == "by" and c.value.key != HOME else c for c in bits.conds))  # "three were issued by A and one by B"
                    part = replace(before.group, start=self.at(i), quant="count", number=told[0], whole=None, pick="", bound="", bits=Bits(), det=(self.at(i), self.to(k)), plural=told[0] > 1)
                    for more, q in self.adjuncts(m, left=1, plural=told[0] > 1):
                        yield Claim("rows", self.at(i), self.to(q), self._framed(part, lead), bits + more), q
        if before.group is not None and (j := self.w(i, "more than the", "less than the", "compared with the", "compared to the", "versus the", "against the")) and self.kind(j) == "M":
            for value, k in self.value(j):  # "totaled $25,800.00, more than the $18,900.00 withdrawn at Meridian Mall"
                for bits, m in (*self.participle(k), *((b, q) for source in (self.who, self.how, self.when) for b, q in source(k))):
                    if bits.conds and not bits.measures and not bits.lists:
                        kept = tuple(c for c in before.group.conds if c.kind not in ("at", "place_is", "both", "to", "from", "party", "day", "amount", "one_of") or c.kind == "day" and not any(x.kind == "day" for x in bits.conds))
                        other_set = replace(before.group, start=self.at(i), quant="bare", number=None, whole=None, pick="", conds=kept, bits=Bits(), plural=True, mass=True, det=(self.at(i), self.to(j)))
                        second = Claim("rows", self.at(i), self.to(m), other_set, bits + Bits(measures=(Measure("total", value, value.start, value.end),)))
                        first = next((x.value for x in (*before.group.bits.measures, *before.scope.measures) if x.role == "total"), None)
                        if self.text(i) in ("more", "less") and (first is None or (first.amount > value.amount) != (self.text(i) == "more")):
                            continue
                        yield second, m
        if before.group is not None and (j := self.w(i, "none of them", "none of which", "none of these", "not one of them", "none", "no single one", "neither of them", "neither")):
            nothing = replace(before.group, start=self.at(i), bits=Bits(), quant="no", number=None, whole=None, pick="", conds=(*before.group.conds, *before.scope.conds), det=(self.at(i), self.to(j)))
            if be := self.p(j, _BE):
                yield from self._after_be(self._framed(nothing, lead), be, done, lead, i)
            yield from self._active(self._framed(nothing, lead), j, done, lead)
        if before.group is not None and (counted := self._next_ones(i)) is not None:  # "The first was $1,500, and the two that followed were $2,000 each"
            size, j = counted
            after = replace(before.group, start=self.at(i), bits=Bits(), quant="next", number=size, whole=None, pick="", conds=tuple(c for c in before.group.conds if c.kind not in ("amount", "day", "rel", "order")), det=(self.at(i), self.to(j)), plural=size > 1)
            if be := self.p(j, _BE):
                yield from self._after_be(self._framed(after, lead), be, done, lead, i)
            yield from self._active(self._framed(after, lead), j, done, lead)
        if i and self.text(i - 1) == "," and (j := self.w(i, "followed")):  # "two purchases were made, followed by a third on March 17"
            for bits, k in ((Bits(), j), *self.when(j)):
                if (m := self.w(k, "by")) and not bits.measures and not bits.lists:
                    for later, q in self.group(m, done):
                        yield Claim("rows", self.at(i), self.to(q), later, Bits((*bits.conds, Cond("order", "after", self.at(i), self.to(m))))), q
        for gap, j in self.value(i):  # "sent out $373,150.00 in total, $38,125.00 more than it received"
            for words, inflow in _each(((("received", "deposited", "credited", "that came in", "that was received", "it received", "taken in", "brought in"), True), (("sent", "withdrawn", "debited", "that went out", "paid out", "that was sent", "sent out", "spent"), False))):
                if (k := self.w(j, "more than", "less than")) and (m := self.w(k, "the amount", "the total", "the total amount", "was", "the sum", "what was", "the money", "the funds")) and (q := self.p(m, words)) and before.form in ("money", "rows", "made_of"):
                    now = (*before.scope.conds, *(before.group.conds if before.group is not None else ()))
                    mine = before.other if before.form == "made_of" else tuple(c for c in now if c.kind != "amount")
                    yield Claim("more", self.at(i), self.to(q), None, lead, value=self.text(j) == "more", other=(mine, (Cond("way", inflow, self.at(m), self.to(q)), *(c for c in now if c.kind == "day")), None, None, gap)), q
            if (k := self.w(j, "more than", "less than")) and before.form in ("money", "rows"):
                for whom, m in self.party(k):
                    if whom.key == HOME:
                        for _, (doing, _), q in self.verb(m, _ACTIVE):
                            now = (*before.scope.conds, *(before.group.conds if before.group is not None else ()))
                            if doing in ("in", "out") and any(c.kind in ("way", "to", "from") for c in now):
                                dates = tuple(c for c in now if c.kind == "day")
                                base = tuple(c for c in now if c.kind != "amount")
                                yield Claim("more", self.at(i), self.to(q), None, lead, value=self.text(j) == "more", other=(base, (Cond("way", doing == "in", self.at(m), self.to(q)), *dates), None, None, gap)), q
        if before.group is not None and (j := self.w(i, "their sum", "the sum", "the total", "their total", "their combined total", "the combined total", "which together")) and (k := self.p(j, ("is", "was", "came to", "were", "being", "totaled", "amounted to"))):
            same_set = replace(before.group, bits=Bits(), quant="every", number=None, conds=(*before.group.conds, *before.scope.conds))
            for value, m in self.value(k):
                yield Claim("rows", self.at(i), self.to(m), same_set, Bits(measures=(Measure("total", value, self.at(i), self.to(m)),))), m
        if (j := self.w(i, "of which", "of this", "of that", "of this amount", "of that amount")) and before.group is not None:  # "deposits were $66,860.80, of which $47,150.00 was in cash"
            for value, k in self.value(self.w(j, ",") or j):
                if be := self.p(k, _BE) or self.w(k, "came"):
                    part = replace(before.group, start=self.at(i), quant="bare", number=None, whole=None, pick="", plural=False, mass=True, bits=Bits(), conds=(*before.group.conds, *before.scope.conds), det=(self.at(i), self.to(j)))
                    for bits, m in self.adjuncts(be, left=3):
                        if bits.conds and not bits.measures and not bits.lists and not value.bound:
                            yield Claim("rows", self.at(i), self.to(m), part, bits + Bits(measures=(Measure("total", value, value.start, value.end),))), m
                    if m := self.w(be, "cash", "in cash", "in currency"):
                        yield Claim("rows", self.at(i), self.to(m), part, Bits((Cond("method", CASH_KINDS, self.at(be), self.to(m)),), (Measure("total", value, value.start, value.end),))), m
        if j := self.w(i, "of which"):
            for part, k in (*self.group(j, ()), *self.mass(j)):
                if part.quant in ("bare", "the", "mass", "whole") and (m := self.w(k, "accounted for", "made up", "were", "represented", "totaled", "amounted to")):
                    for value, q in self.value(m):
                        yield Claim("parts", self.at(i), self.to(q), None, other=((Cond("amount", value, value.start, value.end), *part.conds, *part.meanings[0]),)), q
            for found, k in self.items(j):
                if all(any(c.kind == "amount" for c in entry) and len(entry) > 1 for entry in found):
                    yield Claim("parts", self.at(i), self.to(k), None, other=found), k
        last_named = next((t.name for t in reversed(self.t[:i]) if t.kind == "N" and t.name is not None and t.name.key != HOME and not t.name.place), None)
        if last_named is not None and (j := self.w(i, "from whom", "to whom", "from which", "to which")):  # "sent to Margit Osterhaut, from whom the account had received $1,900"
            for whose, k in self.party(j):
                if whose.key == HOME:
                    m, order = self.in_turn(k, "had", "had also", "had previously", "had earlier")
                    for _, (doing, method), q in self.verb(m, _ACTIVE):
                        if doing in ("in", "out") and (doing == "in") == (self.text(i) == "from"):
                            side = (Cond("from" if doing == "in" else "to", last_named, self.at(i), self.to(q)), *((Cond("method", frozenset({method}), self.at(m), self.to(q)),) if method else ()), *order)
                            yield from self._objects(q, side, done, lead, self.at(i))
        after_which = self.p(i, _BE) if i and self.text(i - 1) == "which" else 0
        if j := after_which or self.w(i, "which was", "which is", "it was", "this was", "that was"):
            for words, more in _each(((_GREATER, True), (_SMALLER, False))):
                if (k := self.p(j, words)) and (m := self.w(k, "any of", "all of", "any other", "every other", "any", "all other", "either of", "both of", "each of") or self.p(k, _THE)):
                    for other, q in self.group(self.p(m, _THE) or m, done):
                        yield Claim("beyond", self.at(i), self.to(q), None, value=more, other=replace(other, quant="every", number=None)), q
        if j := self.w(i, "after which only", "after which", "leaving only"):
            for value, k in self.value(j):
                if m := self.w(k, "remained", "was left", "remained in the account", "was left in the account", "in the account"):
                    yield Claim("balance", self.at(i), self.to(m), None, Bits((Cond("rel", Rel(0, 0, "row"), self.at(i), self.to(m)),)), value=value), m
        for value, moved, m in self._leaves(i):
            yield Claim("balance", self.at(i), self.to(m), None, Bits((Cond("rel", Rel(0, 0, "row"), self.at(i), self.to(m)),)), value=value, other=moved), m
        if before.group is not None and (j := self.w(i, "representing", "accounting for", "comprising", "making up", "or")) and (stated := self._share_of(j)) is not None and (k := self.w(stated[2], "of")):
            part = replace(before.group, quant="mass", bits=Bits(), conds=(*before.group.conds, *before.scope.conds))
            for whole, m in (*self.mass(k), *self.group(k, ())):
                if whole.quant in ("mass", "whole", "the", "every", "bare"):
                    yield Claim("share", self.at(i), self.to(m), replace(whole, quant="mass"), other=part, value=(stated[0], stated[1])), m
        if (j := self.w(i, "it is", "it was", "this was", "that was")) or (j := self.w(i, "which was", "which is")):
            for others, k in self._group_list(j, done):
                yield Claim("same", self.at(i), self.to(k), None, other=others), k

    # ── other kinds of sentence ──

    def _balance(self, i: int, lead: Bits) -> Iterator[tuple[Claim, int]]:
        j = self.w(i, "the account balance", "the balance", "the ledger", "the ledger balance", "the balance of the account", "the ending balance", "the closing balance", "the account's balance", "the running balance", "the account 's balance")
        if j3 := self.w(i, "the balance", "the account balance", "the ledger balance", "the running balance", "the account"):
            for words, highest, bound in _each(((("never fell below", "never dropped below", "stayed above", "remained above", "did not fall below", "did not drop below", "never held less than", "never had less than"), False, "at_least"),
                                          (("never exceeded", "never rose above", "stayed below", "remained below", "did not exceed", "stayed under", "never held more than", "at no time held more than", "never had more than"), True, "at_most"))):
                if k := self.p(j3, words):
                    for value, m in self.value(k):
                        m = self.w(m, "after any posted transaction", "at any point", "at any time") or m
                        for bits, q in self.adjuncts(m, left=1):
                            yield Claim("extreme_balance", self.at(i), self.to(q), None, lead + bits, value=(replace(value, bound=bound), highest)), q
            if k := self.w(j3, "reached its highest point", "reached its highest level", "reached its highest balance", "hit its highest level", "reached its lowest level", "reached its lowest balance", "hit its lowest level", "peaked", "reached its peak", "reached a high", "hit its highest point", "reached its lowest point", "hit a low", "bottomed out"):
                low = "low" in " ".join(t.text for t in self.t[j3:k]) or self.text(k - 1) == "out"
                k = self.p(k, _WHOLE_PERIOD) or k
                k = self.w(k, ", at", ", of", ",", "at", "of", ":") or k
                for value, m in self.value(k):
                    m = self.w(m, ",") or m
                    for bits, q in self.adjuncts(m, left=2):
                        yield Claim("extreme_balance", self.at(i), self.to(q), None, lead + bits, value=(value, not low)), q
        if j and (k := self.w(j, "fell", "dropped", "dipped", "had fallen", "had dropped", "rose", "had risen", "sank")) and self.text(k) in ("below", "under", "above", "over"):
            for value, m in self.value(k):
                for bits, q in self.adjuncts(m, left=2):
                    yield Claim("balance", self.at(i), self.to(q), None, lead + bits, value=value, other=self._moved(j, k)), q
        for words, highest in _each(((("highest", "peak", "maximum", "top", "largest", "high"), True), (("lowest", "minimum", "smallest", "low"), False))):
            if (k := self.w(i, "the", "its", "the account's", "the account 's")) and (m := self.p(k, words)):
                m = self.w(m, "running", "account", "ledger", "recorded", "daily", "end-of-day", "posted", "posted account", "closing") or m
                if m := self.w(m, "balance", "point"):
                    m = self.w(m, "shown", "recorded", "on record", "reached", "of the account") or m
                    m = self.p(m, _WHOLE_PERIOD) or m
                    if m := self.w(m, "was", "is", "of", ",", "stood at", "came to"):
                        for value, q in self._signed(m):
                            q = self.w(q, ",") or q
                            q = self.w(q, "was reached", "was recorded", "reached", "recorded", "occurred", "came", "hit") or q
                            for bits, r in self.adjuncts(q, left=2):
                                yield Claim("extreme_balance", self.at(i), self.to(r), None, lead + bits, value=(value, highest)), r
        if i < self.n and (j2 := self.w(i, "the balance", "the account balance", "the ledger balance", "the running balance", "the closing balance", "the ending balance")):
            for when, k in self.when(j2):
                if when.conds and (m := self.w(k, "was", "stood at", "is", "came to")):
                    for value, q in self.value(self.w(m, "only", "just") or m):
                        yield Claim("balance", self.at(i), self.to(q), None, lead + when, value=value), q
            if m := self.w(j2, "dropped from", "fell from", "rose from", "went from", "climbed from", "decreased from", "increased from", "declined from", "moved from"):
                for value, k in self.value(m):
                    if q := self.w(k, "to"):
                        for second, x in self.value(q):
                            for bits, r in self.adjuncts(x, left=2):
                                if bits.conds or lead.conds:
                                    yield Claim("balance_move", self.at(i), self.to(r), None, lead + bits, value=(value, second), other=self._moved(j2, m)), r
        for value, k in self.value(self.w(i, "only") or i):
            if m := self.w(k, "remained", "was left", "remained in the account", "was left in the account", "was all that remained"):
                if any(c.kind in ("rel", "day") for c in lead.conds):
                    yield Claim("balance", self.at(i), self.to(m), None, lead, value=value), m
        if j and (k := self.w(j, "was", "showed", "read", "ended at", "closed at", "was only", "was just", "had dropped back to", "had dropped to", "had risen back to", "was down to", "was up to", "stood at", "is", "fell to", "had fallen to", "rose to", "had risen to", "dropped to", "was at", "stood at only", "came to", "reached", "had reached", "climbed to", "had climbed to", "peaked at", "sank to", "hovered at", "was reduced to", "had been reduced to", "recovered to", "increased to", "decreased to", "declined to")):
            moved = self._moved(j, k)
            for value, m in self.value(k):
                for bits, q in self.adjuncts(m, left=2):
                    yield Claim("balance", self.at(i), self.to(q), None, lead + bits, value=value, other=moved), q
        if j and (k := self.w(j, "dropped from", "fell from", "rose from", "went from", "climbed from", "decreased from", "increased from", "declined from", "moved from", "was reduced from")):
            for value, m in self.value(k):
                for bits, q in self.adjuncts(m, left=1):
                    if r := self.w(q, "to"):
                        for second, x in self.value(r):
                            for more, end in self.adjuncts(x, left=2):
                                if bits.conds and more.conds:
                                    first = Claim("balance", self.at(i), self.to(q), None, bits, value=value)
                                    way = "down" if value.amount > second.amount else "up"
                                    if self._moved(j, k) in ("", way):
                                        yield Claim("all", self.at(i), self.to(end), other=(first, Claim("balance", self.at(r), self.to(end), None, lead + more, value=second))), end
        if j := self.w(i, "the account was", "the account had been", "the account became", "the account went", "the balance was"):
            never = self.w(j, "never", "not")
            if (k := self.w(j, "overdrawn by", "negative by", "in the negative by", "overdrawn in the amount of")):
                for value, m in self.value(k):
                    for bits, q in self.adjuncts(m, left=2):
                        yield Claim("balance", self.at(i), self.to(q), None, lead + bits, value=replace(value, amount=-value.amount)), q
            if k := self.w(never or j, "overdrawn", "negative"):
                for bits, q in self.adjuncts(k, left=2):
                    yield Claim("overdrawn", self.at(i), self.to(q), None, lead + bits, value=not never), q
        j = self.p(i, _HOME)
        said = ("had a balance of", "held", "carried a balance of", "showed a balance of", "reflected a balance of", "was down to", "was at", "stood at", "ended at", "ended with", "had dropped to", "was left with",
                "had fallen to", "closed at", "closed with a balance of", "ended with a balance of", "had only", "was left with a balance of", "had an available balance of", "was reduced to")
        if j:
            if (k := self.w(j, ", which")) and (m := self.p(k, said)):
                for value, q in self.value(m):
                    for bits, r in self.adjuncts(q, left=2):
                        if (x := self.w(r, ",")) and (y := self.p(x, said)):
                            for second, z in self.value(y):
                                for more, end in self.adjuncts(z, left=2):
                                    first = Claim("balance", self.at(i), self.to(r), None, lead + bits, value=value)
                                    yield Claim("all", self.at(i), self.to(end), other=(first, Claim("balance", self.at(x), self.to(end), None, lead + more, value=second))), end
            if m := self.p(j, said):
                for value, q in self.value(m):
                    for bits, r in self.adjuncts(q, left=2):
                        yield Claim("balance", self.at(i), self.to(r), None, lead + bits, value=value, other=self._moved(j, m)), r

    def _moved(self, i: int, j: int) -> str:
        """Whether "had fallen to", "rose to" or "was down to" says which way the balance went."""
        said = set(self.words(i, j).split())
        return "down" if said & {"fell", "fallen", "dropped", "drop", "declined", "decreased", "reduced", "down", "sank", "fall"} else "up" if said & {"rose", "risen", "climbed", "increased", "grew", "grown", "up", "rise"} else ""

    def _people(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "Five different people sent money by Zelle", "the Zelle senders were ...", "Juniper Vale is the only wire recipient"."""
        start = self.at(i)
        money = ("money", "funds", "payments", "wires", "wires into the account", "money into the account", "money to the account", "funds to the account", "payments into the account", "deposits")
        if (found := self.number(i)) and (k := self.p(self.w(found[1], "different", "separate", "distinct") or found[1], _PEOPLE + _FIRMS)):
            called = self._party_noun(self.w(found[1], "different", "separate", "distinct") or found[1], k, "")
            for _, (doing, method), m in self.verb(k, _ACTIVE):
                if doing in ("out", "in"):
                    side = "from" if doing == "out" else "to"
                    group = Group(start, self.to(m), "bare", label="payment", head=(start, self.to(k)))
                    who = (Cond("way", side == "from", self.at(k), self.to(m)), *((Cond("method", frozenset({method}), self.at(k), self.to(m)),) if method else ()))
                    whom = next((x for whose, x in self.party(m) if whose.key == HOME), 0) if doing == "out" else 0
                    for value, q in self.value(self.w(whom, "a total of", "a combined", "a combined total of", "an aggregate of") or whom) if whom else ():  # "three people sent Mr. Oduya a combined $2,000"
                        for bits, r in self.adjuncts(q, left=3):
                            sent = Measure("parties", (found[0], side, ()), start, self.to(k))
                            yield Claim("rows", start, self.to(r), self._framed(group, lead), replace(bits, conds=(replace(who[0], end=self.to(whom)), *who[1:], *(replace(c, value=(c.value[0], side)) for c in called), *bits.conds), measures=(*bits.measures, sent, Measure("total", value, self.at(whom), self.to(q))))), r
                    for q in {self.p(m, money), self.p(whom, money) if whom else 0, m, whom} - {0}:
                        wires = (Cond("method", frozenset({"wire"}), self.at(m), self.to(q)),) if q > m and "wires" in (self.text(m), self.text(q - 1)) else ()
                        for bits, r in self.adjuncts(q, left=3):
                            measured = Measure("parties", (found[0], side, ()), start, self.to(k))
                            of_kind = tuple(replace(c, value=(c.value[0], side)) for c in called)
                            yield Claim("rows", start, self.to(r), self._framed(group, lead), replace(bits, conds=(*who, *wires, *of_kind, *bits.conds), measures=(*bits.measures, measured))), r
        j = self.w(i, "the")
        if j:
            for conds, k in self._described(j):
                for nouns, side in _each(((("senders", "originators", "remitters", "payers"), "from"), (("recipients", "payees", "beneficiaries", "receivers"), "to"))):
                    if (m := self.p(k, nouns)) and (be := self.p(m, ("were", "are", "include", "included"))):
                        for names, q in self._party_list(be):
                            group = Group(start, self.to(m), "bare", conds=conds, label="payment", head=(start, self.to(m)))
                            yield Claim("only_parties", start, self.to(q), self._framed(group, lead), value=side, other=(names, "include" not in self.text(m))), q
        for name, k in self.party(i):
            if (be := self.p(k, _BE)) and (m := self.w(be, "the only", "the sole")):
                for conds, q in self._described(m):
                    for nouns, side in _each(((("payee", "recipient", "beneficiary", "receiver"), "to"), (("sender", "payer", "originator", "remitter"), "from"))):
                        if conds and (r := self.p(q, nouns)):
                            for bits, x in self.adjuncts(r, left=2):
                                yield Claim("only_party", start, self.to(x), None, lead + replace(bits, conds=(*conds, *bits.conds)), value=side, other=name), x

    def _described(self, i: int, left: int = 3) -> Iterator[tuple[tuple[Cond, ...], int]]:
        """Adjectives without their noun: "outgoing wire", "Zelle"."""
        yield (), i
        if left:
            for cond, j in self._adjectives(i):
                for more, k in self._described(j, left - 1):
                    yield ((cond, *more) if cond is not None else more), k

    def _portion(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "Cash deposits made up $76,050.00 of the $81,630.00 credited"."""
        for part, j in (*self.mass(i), *self.group(i, done)):
            if part.quant in ("bare", "the", "mass", "whole", "every") and (k := self.w(j, "made up", "accounted for", "represented", "comprised", "constituted", "were", "was")):
                for value, m in self.value(k):
                    if q := self.w(m, "of the"):
                        for whole, r in self.value(q):
                            for words, way in _each(((("credited", "deposited", "that came in", "received", "in credits", "in deposits", "coming in", "credited to the account", "in total credits", "taken in"), True),
                                               (("debited", "withdrawn", "that went out", "paid out", "in debits", "in withdrawals", "going out", "debited from the account", "in total debits", "sent out"), False))):
                                if x := self.p(r, words):
                                    side = Cond("way", way, self.at(r), self.to(x))
                                    one = Claim("rows", self.at(i), self.to(m), self._framed(replace(part, conds=(*part.conds, side)), lead), Bits(measures=(Measure("total", value, self.at(j), value.end),)))
                                    everything = Group(self.at(q), self.to(x), "bare", conds=(side, *lead.conds), label="credit" if way else "debit", head=(self.at(q), self.to(x)))
                                    all_of_it = Claim("rows", self.at(q), self.to(x), everything, Bits(measures=(Measure("total", whole, whole.start, whole.end),)))
                                    yield Claim("all", self.at(i), self.to(x), other=(one, all_of_it)), x

    def _starts_or_ends(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "Activity begins with a $412.36 payroll deposit on August 1", "the export ends with a balance of $7,145.24"."""
        j = self.p(self.w(i, "the", "account", "this") or i, _OBSERVERS)
        if not j:
            return
        for words, pick in _each(((("begins", "began", "starts", "started", "opens", "opened", "commenced"), "first"), (("ends", "ended", "closes", "closed", "concludes", "concluded", "finishes", "finished"), "last"))):
            if k := self.p(j, words):
                everything = Group(self.at(i), self.to(k), "the", pick=pick, plural=False, label="transaction", head=(self.at(i), self.to(k)))
                if m := self.w(k, "with a balance of", "with a closing balance of", "with an ending balance of", "with a final balance of", "at a balance of"):
                    for value, q in self.value(m):
                        yield Claim("balance", self.at(i), self.to(q), None, Bits((Cond("rel", Rel(0, 0, "row", everything), self.at(i), self.to(k)),)) if pick == "last" else
                                    Bits((Cond("rel", Rel(-36_500, 0, "order", everything), self.at(i), self.to(k)),)), value=value), q
                if m := self.w(k, "with"):
                    for others, q in self._group_list(m, done):
                        yield Claim("same", self.at(i), self.to(q), everything, other=others), q
                if m := self.w(k, "on", "in"):
                    if (cond := self._day_cond(m) if self.kind(m) in ("D", "P") else None) is not None:
                        yield Claim("rows", self.at(i), self.to(m + 1), everything, Bits((cond,))), m + 1

    def _month_saw(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "June saw three checks", "Feb 14 shows both a $9,350.00 cash deposit and a $4,385.50 payroll debit"."""
        if self.kind(i) not in ("D", "P") or (when := self._day_cond(i)) is None:
            return
        if j := self.w(i + 1, "saw", "shows", "showed", "had", "brought", "included", "includes", "shows both", "saw both", "had both"):
            when = replace(when, end=self.to(j))
            for groups, k in self._group_list(j, done):
                for bits, m in self.adjuncts(k, left=2):
                    if len(groups) == 1:
                        yield Claim("rows", self.at(i), self.to(m), self._framed(replace(groups[0], conds=(*groups[0].conds, when)), lead), bits), m
                    elif m == k:
                        yield Claim("all", self.at(i), self.to(k), other=tuple(Claim("rows", g.start, g.end, self._framed(replace(g, conds=(*g.conds, when)), lead)) for g in groups)), k

    def _statistic(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "The average amount of the five outbound wires was $25,000", "the total amount deposited in cash was ..."."""
        for words, role in _each(((("the average", "the mean"), "average"), (("the total", "the combined total", "the aggregate", "the combined", "the sum"), "total"))):
            if j := self.p(i, words) or (self.w(i, "the dollar", "the value of", "the dollar value of", "the amount of") and 0):
                k = self.w(j, "amount", "value", "size", "dollar amount", "amount of", "value of", "size of", "of", "dollar value of", "dollar amount of") or j
                for group, m in (*self.group(k, done), *self.mass(k)):
                    if group.quant in ("bare", "the", "every", "mass", "whole", "count") and (be := self.p(m, ("was for", "were for", "was", "is", "were", "came to", "amounted to", "stood at", "came out at"))):
                        chosen = replace(group, quant="the" if group.number is not None else "bare", plural=True)
                        for value, q in self.value(be):
                            for bits, r in self.adjuncts(q, left=2):
                                measured = Measure(role, value, value.start, self.to(q))
                                yield Claim("rows", self.at(i), self.to(r), self._framed(chosen, lead), replace(bits, measures=(*bits.measures, measured))), r

    def _leaving(self, i: int) -> Iterator[tuple[Claim, int]]:
        if j := self.w(i, "bringing the total", "bringing total", "for total", "bringing the total for", "bringing the total of", "bringing the combined total of", "which brought the total", "which brought total", "brought total", "brought the total", "which brought the combined total of", "for a total in"):
            for group, k in self.group(j, ()):
                if group.quant in ("bare", "the") and (m := self.w(k, "to", "of")):
                    for value, q in self.value(m):
                        yield Claim("rows", self.at(i), self.to(q), replace(group, quant="bare", plural=True), Bits(measures=(Measure("total", value, self.at(i), self.to(q)),))), q
        if j := self.w(i, "leaving a balance of", "leaving an account balance of", "leaving the balance at", "bringing the balance to", "leaving only", "leaving", "which left a balance of", "leaving a closing balance of",
                       "leaving an ending balance of", "bringing the account balance to", "leaving the account balance at", "leaving the account with", "leaving the account with a balance of"):
            for value, k in self.value(j):
                k = self.w(k, "in the account", "in it") or k
                yield Claim("balance", self.at(i), self.to(k), None, Bits((Cond("rel", Rel(0, 0, "row"), self.at(i), self.to(k)),)), value=value), k

    def _ledger_words(self, i: int, lead: Bits) -> Iterator[tuple[Claim, int]]:
        """What a structured draft says of its own ledger: who owns an account, which countries, what stretch of time."""
        for name, j in self.party(i):
            if i == 0 and self.is_end(j) and name.ref:
                yield Claim("identity", self.at(i), self.to(j), other=name), j
            if (k := self.w(j, "owns", "owned", "held active relationship on", "holding", "controlling", "controlling account", "controls", "controlled", "holds", "held", "operates", "operated", "owns account", "owned account", "controlled account", "operates account", "holds account")) and self.kind(k) == "N":
                held = self.t[k].name
                assert held is not None
                for bits, m in self.adjuncts(k + 1, left=1):
                    yield Claim("owns", self.at(i), self.to(m), None, bits, other=(name, held)), m
                if (m := self.w(k + 1, "at")) and self.kind(m) == "N" and (event := self.t[m].name) is not None and event.key.startswith("tx:"):
                    yield Claim("owns", self.at(i), self.to(m + 1), None, Bits((Cond("party", event, self.at(m), self.to(m + 1)),)), other=(name, held)), m + 1
        j = self.w(i, "source-recorded jurisdictions :", "source-recorded jurisdictions", "source-recorded jurisdiction", "jurisdictions :", "jurisdiction :", "countries :") or (i if i == 0 else 0)
        codes: list[str] = []
        k = j
        while k < self.n and (code := self._country_code(k)):
            codes.append(code)
            k = self.w(k + 1, ",", "and", ", and") or k + 1
        if codes and (self.is_end(k) or self.text(k - 1) == ",") and self.kind(k) not in ("w", "M", "N"):
            yield Claim("jurisdictions", self.at(i), self.to(k), other=tuple(codes)), k
        j = self.w(i, "observed on", "observed utc timeframe", "observed activity spans", "activity occurred on", "observed", "activity on", "timeframe") or i
        if self.kind(j) in ("D", "P") and self.t[j].fact is not None and (i == 0 or j > i):
            fact = self.t[j].fact
            assert fact is not None
            end = self.w(j + 1, "utc") or j + 1
            if fact.first is not None and fact.last is not None and not fact.problem and self.is_end(end):
                closing = int(fact.extra[0]) if fact.kind == "SPAN" and fact.word == "range" and fact.extra else fact.minute
                yield Claim("timeframe", self.at(i), self.to(end), other=((fact.first, fact.minute), (fact.last, closing))), end

    def _country_code(self, i: int) -> str:
        if self.kind(i) == "C" and (fact := self.t[i].fact) is not None:
            return fact.word
        return self.text(i).upper() if self.kind(i) == "w" and self.t[i].capitals and self.text(i).upper() in _CODES else ""

    # ── the balance at both ends ──

    def _signed(self, i: int) -> Iterator[tuple[Value, int]]:
        """A balance, which may be below zero: "negative $455.75", "-$455.75"."""
        if j := self.w(i, "negative", "a negative", "minus", "-"):
            for value, k in self.value(j):
                if not value.bound:
                    yield replace(value, amount=-value.amount, start=self.at(i)), k
        else:
            yield from self.value(i)

    def _opened_or_closed(self, i: int, lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "The account opened the period with $3,214.66 and closed it on March 15 with $2,587.43"."""
        j = self.p(i, _HOME) or self.w(i, "it", "the balance") or (i if i and self.text(i - 1) in ("and", ",") and self.w(i, "closed", "ended", "finished", "concluded") else 0)
        if not j:
            whole = Group(self.at(i), self.at(i), "the", pick="first", plural=False)
            for words, pick in _each(((("the opening balance",), "first"), (("the closing balance",), "last"))):
                if (k := self.p(i, words)) and (m := self.w(self.p(k, _WHOLE_PERIOD) or k, "was", "stood at", "of", ":", "is", "came to", ",")):
                    for value, q in self._signed(m):
                        yield self._edge(i, q, value, pick, whole, lead), q
            return
        for words, pick in _each(((("opened", "began", "started", "commenced", "entered"), "first"), (("closed", "ended", "finished", "concluded", "closed out", "exited"), "last"))):
            if not (k := self.p(j, words)):
                continue
            k = self.p(k, ("the period", "the review period", "the statement period", "it", "the month", "the export", "the reporting period", "the time period", "the quarter", "the review")) or k
            for bits, m in ((Bits(), k), *self.when(k)) if self.kind(k) not in ("D", "P") else ((Bits((c,)), k + 1) for c in (self._day_cond(k),) if c is not None):
                if any(c.kind != "day" for c in bits.conds) or bits.measures or bits.lists:
                    continue
                m = self.w(m, ",") or m
                if q := self.w(m, "with", "at", "with a balance of", "at a balance of", "with an opening balance of", "with a closing balance of", "with just", "with only", "with a negative balance of", "holding", "with a remaining balance of", "on a balance of"):
                    for value, r in self._signed(q):
                        r = self.w(r, "in the account", "on deposit") or r
                        yield self._edge(i, r, value, pick, Group(self.at(i), self.to(k), "the", pick=pick, plural=False), lead + bits), r

    def _edge(self, i: int, j: int, value: Value, pick: str, everything: Group, lead: Bits) -> Claim:
        """The balance before the first or after the last transaction on file."""
        everything = replace(everything, pick=pick)
        rel = Rel(-36_500, 0, "order", everything) if pick == "first" else Rel(0, 0, "row", everything)
        return Claim("balance", self.at(i), self.to(j), None, lead + Bits((Cond("rel", rel, self.at(i), self.to(j)),)), value=value)

    def _net(self, i: int, lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "a net decrease of $627.23", "for a net outflow of $1,200", "... and debits totaled $539,190, a difference of $260"."""
        if not lead.conds and (j := self.w(i, "a difference of", "leaving a difference of", "for a difference of", "a gap of", "the difference being")):
            for value, q in self.value(j):
                yield Claim("difference", self.at(i), self.to(q), None, Bits(), value=value), q
        # "The first was for $9,500 and the second for $6,400, a combined $15,900"
        if not lead.conds and i and self.text(i - 1) == "," and (j := self.w(i, "a combined total of", "for a combined total of", "a combined", "for a combined", "or a combined")):
            for value, q in self.value(j):
                yield Claim("difference", self.at(i), self.to(q), None, Bits(), value=value, other="sum"), q
        j = self.w(i, "a net", "for a net", "resulting in a net", "representing a net", "the net", "an overall", "for an overall")
        if j and (k := self.w(j, "decrease", "increase", "outflow", "inflow", "loss", "gain", "reduction", "change", "decline", "drop", "rise", "difference")) and (m := self.w(k, "of", "was", "came to")):
            word = self.text(k - 1)
            way = "up" if word in ("increase", "inflow", "gain", "rise") else "down" if word in ("decrease", "outflow", "loss", "reduction", "decline", "drop") else ""
            for value, q in self.value(m):
                for bits, r in self.adjuncts(q, left=1):
                    yield Claim("net", self.at(i), self.to(r), None, lead + bits, value=value, other=way), r

    # ── fees, and money that left in a few ways only ──

    def _fee_on_each(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "The bank charged a fee of $45.00 on each of the five outgoing wires and $15.00 on each of the four incoming wires"."""

        def on_each(at: int, fee: Group) -> Iterator[tuple[Claim, int]]:
            for words in (("on", "for", "per", "against", "with", "to", "in connection with", "in respect of"),):
                if k := self.p(at, words):
                    for wires, m in self.group(k, done):
                        if (wires.quant == "every" or self.text(k - 1) == "per") and not wires.bits.lists:
                            sums = wires.bits.measures  # "for each wire, for a total of $90": the fees add up to it, not the wires
                            wires = replace(wires, quant="every", bits=Bits())
                            yield Claim("each_with", self.at(i), self.to(m), self._framed(wires, lead), Bits(measures=sums), other=fee), m

        def a_fee(at: int) -> Iterator[tuple[Group, int]]:
            for fee, m in self.group(at, done):
                if fee.label == "fee" and fee.quant in ("a", "bare", "the"):
                    yield fee, m

        begin = self.w(i, "the bank", "the institution", "the credit union", "first", "it") or i
        k = self.w(begin, "charged", "assessed", "imposed", "applied", "deducted", "collected") if begin != i else 0
        k = k or self.w(self.p(i, _HOME) or i, "was charged", "was assessed", "incurred", "paid", "was billed")
        for fee, m in a_fee(k) if k else ():
            for first, q in on_each(m, fee):
                yield first, q
                claims: tuple[Claim, ...] = (first,)
                at = q
                while (r := self.w(at, "and", ", and", ",")) and (found := next(((v, x) for v, x in self.value(r)), None)) and first.group is not None:
                    more = next(on_each(found[1], replace(fee, start=found[0].start, conds=(*(c for c in fee.conds if c.kind != "amount"), Cond("amount", found[0], found[0].start, found[0].end)), bits=Bits())), None)
                    if more is None:
                        break
                    claims = (*claims, more[0])
                    at = more[1]
                    yield Claim("all", self.at(i), self.to(at), other=claims), at
        for fee, m in a_fee(i):
            if (be := self.p(m, _BE)) and (q := self.w(be, "charged", "assessed", "imposed", "applied", "posted", "deducted", "recorded", "incurred")) :
                yield from on_each(q, fee)
        for wires, m in self.group(i, done):
            if wires.quant in ("every", "bare", "the") and (k := self.w(m, "carried", "incurred", "was assessed", "were assessed", "was charged", "were each charged", "each carried", "each incurred", "were each assessed", "had", "each had", "came with", "each came with", "triggered", "generated", "was accompanied by",
                                                                       "were each accompanied by", "were accompanied by", "was subject to", "resulted in", "drew")):
                for fee, q in a_fee(k):
                    if wires.quant == "every" or wires.plural:
                        yield Claim("each_with", self.at(i), self.to(q), self._framed(replace(wires, quant="every"), lead), other=fee), q

    def _only_through(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "Money left the account only through two checks, an ACH debit and a service charge", "$4,600 left the account through A and B"."""
        for group, j in self.mass(i):
            if group.quant in ("mass", "whole", "every") and not group.bits.measures and not group.bits.lists:
                for _, doing, k in self.verb(j, _HAPPENED):
                    if doing != "light" and (m := self.w(k, "only through", "only by", "only via", "only in the form of", "solely through", "exclusively through", "only as")):
                        way = Cond("way", doing == "deposit", self.at(j), self.to(k))
                        for others, q in self._group_list(m, done):
                            everything = self._framed(replace(group, quant="every", conds=(*group.conds, way), det=(self.at(i), max(group.det[1], self.to(j)))), lead)
                            yield Claim("same", self.at(i), self.to(q), everything, other=others), q
        for others, j in self._group_list(i, done, bare_ok=True):
            if len(others) > 1 and (k := self.w(j, *_TOGETHER)) and all(self._named_whole(g) for g in others):
                if m := self.p(k, _TOTALED):
                    for value, q in self.value(m):
                        yield Claim("made_of", self.at(i), self.to(q), None, lead, value=value, other=others), q
                for words, inflow in _each(((("took", "took out", "moved", "removed", "drew", "withdrew", "pulled"), False), (("brought", "brought in", "added", "contributed", "put"), True))):
                    if m := self.p(k, words):
                        for value, q in self.value(self.w(m, "a total of", "a combined") or m):
                            q = self.w(q, "in cash") or q
                            r = self.w(q, "out of the account", "from the account", "out") if not inflow else self.w(q, "into the account", "to the account", "in")
                            if r or self.is_end(q):
                                yield Claim("made_of", self.at(i), self.to(r or q), None, lead + Bits((Cond("way", inflow, self.at(k), self.to(r or q)),)), value=value, other=others), r or q
        for value, j in self.value(self.w(i, "a total of", "a combined", "a further") or i):
            for bits, at in self.adjuncts(j, left=1):
                for _, doing, k in self.verb(at, _HAPPENED) if not bits.lists and not bits.measures else ():
                    if doing != "light" and (m := self.w(k, "through", "via", "by", "in", "in the form of", "as")):
                        for others, q in self._group_list(m, done):
                            if all(self._named_whole(g) for g in others):
                                yield Claim("made_of", self.at(i), self.to(q), None, lead + bits + Bits((Cond("way", doing == "deposit", self.at(at), self.to(k)),)), value=value, other=others), q

    def _each_larger(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "Each wire was larger than the one before"."""
        for group, j in self.group(i, done):
            if group.quant != "every" or not (k := self.w(j, "was", "were")):
                continue
            for words, up in _each(((("larger", "bigger", "higher", "greater"), True), (("smaller", "lower"), False))):
                if (m := self.p(k, words)) and (q := self.w(m, "than the one before", "than the last", "than the previous one", "than the one before it", "than the one that came before", "than the previous", "than the preceding one")):
                    yield Claim("rows", self.at(i), self.to(q), self._framed(replace(group, quant="the", plural=True), lead), Bits(measures=(Measure("trend", up, self.at(k), self.to(q)),))), q

    def _first_or_last_of_all(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "The last transaction in the export is a $6,900.00 wire to Tamsin Vale Imports LLC"."""
        for words, edge in _each(((("the final", "the last", "the most recent", "the latest"), "last"), (("the first", "the earliest"), "first"))):
            j = self.w(self.p(i, words) or self.n, "transaction", "activity", "entry", "posting", "item", "recorded transaction", "posted transaction")
            if not j:
                continue
            j = self.p(j, (*_WHOLE_PERIOD, "in the export", "on the account", "in the records", "on the statement", "in the statement", "in the account", "in the history", "on record", "shown")) or j
            for group, k in self.group(self.w(j, "is", "was") or self.n, done) if self.w(j, "is", "was") else ():
                if group.quant in ("a", "the") and not group.plural:
                    for bits, m in self.adjuncts(k, plural=False, left=4):
                        yield Claim("edge_is", self.at(i), self.to(m), value=edge, other=Claim("rows", group.start, self.to(m), self._framed(group, lead), bits)), m

    def _are_of_a_kind(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "Fourteen of the 26 transactions were debits"."""
        for group, j in self.group(i, done):
            if group.quant in ("count", "every", "most", "half", "no", "but") and (be := self.w(j, "were", "are")):
                for kind, k in self.group(be, done):
                    if kind.quant == "bare" and kind.plural and kind.label != "transaction" and not kind.bits.measures and not kind.bits.lists:
                        yield Claim("rows", self.at(i), self.to(k), self._framed(group, lead), Bits((*kind.conds, *kind.meanings[0]))), k

    def _note_says(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "The memo on the September 9 wire from Marguerite Ellsfield reads "INVESTMENT"."""
        for group, j in self.group(self.w(i, "the memo on", "the memo of", "the memo for", "the note on", "the note with", "the note for", "the memo line on", "the memo line of", "the description of", "the reference on") or self.n, done):
            if (k := self.w(j, "reads", "read", "says", "said", "was", "is", "states", "stated")) and (quoted := self._quoted(k)) is not None and self.text(k) == '"':
                yield Claim("rows", self.at(i), self.to(quoted[1]), self._framed(group, lead), Bits((Cond("words", quoted[0], self.at(i), group.start), Cond("words", quoted[0], self.at(j), self.to(quoted[1]))))), quoted[1]

    def _nobody_else(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "No wires were sent to anyone other than Garnet Escrow": every wire that was sent went there."""
        for group, j in self.group(i, done):
            if group.quant != "no" or not (be := self.p(j, _BE)):
                continue
            for _, (doing, method), k in self.verb(be, _PARTICIPLES):
                if doing not in ("in", "out") or method:
                    continue
                side = next((s for s in ("to", "from") if self.text(k) == s), "")
                m = self.w(k + 1, "anyone other than", "anyone else but", "any party other than", "any beneficiary other than", "any recipient other than", "any company other than", "any person other than", "anybody other than", "anyone except", "anyone but") if side else 0
                for name, q in self.party(m) if m and (side == "to") == (doing == "out") else ():
                    way = Cond("way", doing == "in", self.at(be), self.to(k))
                    all_of_them = replace(group, quant="every", conds=(*group.conds, way))
                    yield Claim("rows", self.at(i), self.to(q), self._framed(all_of_them, lead), Bits((Cond(side, name, self.at(k), self.to(q)),))), q

    def _each_their_own(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "Marla Oyelaran and Petra Lindqvale sent Volkmer $1,975.00 and $1,500.00, respectively"."""
        for names, j in self._party_list(i):
            for _, (doing, method), k in self.verb(self.w(j, "each") or j, _ACTIVE):
                if doing not in ("in", "out"):
                    continue
                side = "from" if doing == "out" else "to"
                whom = next(((n, q) for n, q in self.party(k)), None) if doing == "out" else None
                start = whom[1] if whom is not None else k
                also = ((Cond("to", whom[0], self.at(k), self.to(whom[1])),) if whom is not None else ()) + ((Cond("method", frozenset({method}), self.at(j), self.to(k)),) if method else ())
                group = Group(self.at(i), self.to(k), "bare", label="payment", head=(self.at(i), self.to(k)))
                if self.w(j, "each"):  # "A, B and C each sent two Zelle payments"
                    for own, m in self.group(start, done):
                        if own.quant in ("a", "count") and not own.whole:
                            for bits, q in self.adjuncts(m, plural=own.plural, left=3):
                                if not any(x.role == "total" for x in (*bits.measures, *own.bits.measures)):
                                    yield Claim("all", self.at(i), self.to(q), other=tuple(
                                        Claim("rows", own.start, self.to(q), self._framed(own, lead), replace(bits, conds=(Cond(side, n, self.at(i), self.to(k)), *also, *bits.conds))) for n in names)), q
                to_home = next((q for n, q in self.party(k) if n.key == HOME), 0) if doing == "out" else 0
                if self.w(j, "each"):  # "Halina Dove and Jarrett Umber each sent Achterberg $650.00"
                    for value, m in (x for y in {start, to_home} - {0} for x in self.value(y)):
                        for bits, q in self.adjuncts(m, left=3):
                            one = Group(self.at(i), self.to(m), "a", conds=(Cond("amount", value, value.start, value.end),), label="payment", head=(self.at(i), self.to(m)), plural=False)
                            if not any(x.role in ("total", "count") for x in bits.measures):
                                yield Claim("all", self.at(i), self.to(q), other=tuple(Claim("rows", self.at(i), self.to(q), self._framed(one, lead), replace(bits, conds=(Cond(side, n, self.at(i), self.to(k)), *(also if m and to_home == 0 else ()), *bits.conds))) for n in names)), q
                for found, m in self.values(start):
                    if len(found) != len(names):
                        continue
                    pairs = tuple((Cond(side, n, self.at(i), self.to(j)), Cond("amount", v, v.start, v.end)) for n, v in zip(names, found, strict=True))
                    for bits, q in self.adjuncts(self.w(m, ", respectively", "respectively", ", respectively ,") or m, left=3):
                        yield Claim("rows", self.at(i), self.to(q), self._framed(group, lead), replace(bits, conds=(*also, *bits.conds), lists=(*bits.lists, Items(pairs, self.at(i), self.to(m), True)))), q

    def _role_located(self, i: int, lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "The receiving account is held in the Cayman Islands", "the recipient is a Cayman Islands business"."""
        for words, side in _each((
            (("the recipient", "the receiving account", "the beneficiary", "the receiving party", "the recipient account", "the beneficiary account", "the receiving bank", "the payee"), "to"),
            (("the sender", "the sending account", "the originator", "the sending party", "the sending bank"), "from"),
        )):
            j = self.p(i, words)
            if not j or lead.conds:
                continue
            if k := self.w(j, "belongs to a", "belongs to an", "is held by a", "is a", "is an"):
                noun = self.w(k, "company", "business", "corporation", "firm", "individual", "person")
                if noun and self.p(j, ("belongs to a", "belongs to an", "is held by a", "is a", "is an")):
                    for bits, m in self._country(noun, "party"):
                        yield Claim("role_located", self.at(i), self.to(m), value=side, other=(bits.conds[0], self.text(k))), m
                if self.kind(k) == "C" and (m := self.w(k + 1, "company", "business", "corporation", "firm", "individual", "person")):
                    fact = self.t[k].fact
                    assert fact is not None
                    yield Claim("role_located", self.at(i), self.to(m), value=side, other=(Cond("country", ((fact.word,), "party", False), self.at(k), self.to(k + 1)), self.text(m - 1))), m
            if k := self.w(j, "is", "was", "is held"):
                for bits, m in self._country(k, "party"):
                    yield Claim("role_located", self.at(i), self.to(m), value=side, other=(bits.conds[0], "")), m

    def _more(self, i: int, lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "More money was wired to Northgate than to Delmar", "took in more U.S. dollars than it paid out"."""
        j = self.w(i, "more", "less", "more money", "more cash", "less money", "less cash", "more funds")
        if j and (be := self.p(j, _BE)):
            for _, (doing, method), k in self.verb(be, _PARTICIPLES):
                for left, m in self.adjuncts(k, left=2):
                    if q := self.w(m, "than"):
                        for right, r in self.adjuncts(q, left=2):
                            one, two = self.settle(doing, method, left, self.at(be), self.to(k)), self.settle(doing, method, right, self.at(be), self.to(k))
                            if left.conds and right.conds and one is not None and two is not None:
                                yield Claim("more", self.at(i), self.to(r), None, lead, value=self.text(i) == "more", other=(one, two)), r

        if j and (first := next(iter(self.verb(j, _HAPPENED)), None)):  # "more money left the account by wire than came into it by wire"
            for left, m in self.adjuncts(first[2], left=2):
                if (q := self.w(m, "than")) and (second := next(iter(self.verb(q, _HAPPENED)), None)):
                    for right, r in self.adjuncts(self.w(second[2], "into it", "to it", "in to it") or second[2], left=2):
                        if first[1] != "light" and second[1] != "light" and not left.measures and not right.measures and not left.lists and not right.lists:
                            sides_of = tuple((Cond("way", x[1] == "deposit", self.at(i), self.to(r)), *b.conds) for x, b in ((first, left), (second, right)))
                            yield Claim("more", self.at(i), self.to(r), None, lead, value=self.text(i) == "more", other=sides_of), r

        def whole(group: Group, *, totals: bool = False) -> bool:
            """Whether a set is named without anything that would have to be checked on its own."""
            told = [m for m in group.bits.measures if not (totals and m.role == "total")]
            sized = any(c.kind == "amount" for c in group.conds)  # "less than $10,000" compares with an amount, not with a set
            return group.quant in ("mass", "whole", "bare", "the", "every") and group.number is None and not group.pick and not told and not group.bits.lists and not sized

        for counted, j in self.group(i, ()):  # "The three outgoing wires alone exceeded all credits by more than $27,000"
            if counted.quant in ("the", "every") and counted.number is not None and whole(replace(counted, number=None), totals=True):
                for claim, k in self._more_than(replace(counted, number=None), j, i, lead, whole):
                    yield Claim("all", self.at(i), self.to(k), other=(Claim("rows", self.at(i), self.to(j), self._framed(counted, lead)), claim)), k

        for a, j in (*self.mass(i), *self.group(i, ())):
            if not whole(a, totals=True):
                continue
            yield from self._more_than(a, j, i, lead, whole)
            base = (*a.conds, *a.meanings[0])
            be = self.p(j, ("was", "were"))
            if not be or not whole(a):
                continue
            yield from self._was_more(a, base, be, i, lead, whole)
        yield from self._took_in_more(i, lead)

    def _more_than(self, a: Group, j: int, i: int, lead: Bits, whole: Callable[..., bool]) -> Iterator[tuple[Claim, int]]:
        """ "Total credits of $84,565.25 slightly exceeded total debits of $83,917.73", "exceeded all credits by $27,000"."""
        j = self.w(j, ",") or j
        for base in ((*a.conds, *a.meanings[0]),):
            if (k := self.w(j, "nearly equaled", "roughly equaled", "closely matched", "almost equaled", "approximately equaled", "were nearly equal to", "was nearly equal to", "closely tracked", "were roughly equal to", "was roughly equal to", "nearly matched", "roughly matched", "were close to", "was close to")) and self.kind(k) != "M":
                k = self.w(k, "the amount of", "the total of", "the value of", "the total amount of") or k
                for b, m in (*self.mass(k), *self.group(k, ())):
                    if whole(b, totals=True):
                        yield Claim("near", self.at(i), self.to(m), None, lead, other=(base, (*b.conds, *b.meanings[0]), *(next((x.value for x in g.bits.measures), None) for g in (a, b)))), m
            if (k := self.w(j, "exceeded", "outpaced", "outweighed", "fell short of", "slightly exceeded", "narrowly exceeded", "far exceeded")) and self.kind(k) != "M":
                for b, m in (*self.mass(k), *self.group(k, ())):
                    if not whole(b, totals=True):
                        continue
                    pair = (base, (*b.conds, *b.meanings[0]))
                    stated = tuple(next((x.value for x in g.bits.measures), None) for g in (a, b))
                    for bits, q in self.adjuncts(m, left=1):
                        yield Claim("more", self.at(i), self.to(q), None, lead + bits, value=self.text(j) != "fell", other=(*pair, *stated)), q
                    if q := self.w(m, "by"):
                        for gap, r in self.value(q):
                            for bits, x in self.adjuncts(r, left=1):
                                yield Claim("more", self.at(i), self.to(x), None, lead + bits, value=self.text(j) != "fell", other=(*pair, *stated, gap)), x

    def _was_more(self, a: Group, base: tuple[Cond, ...], be: int, i: int, lead: Bits, whole: Callable[..., bool]) -> Iterator[tuple[Claim, int]]:
        """ "Deposits were higher in March than in April", "money sent by wire was far greater than the payroll coming in"."""
        for _ in (0,):
            if k := self.w(be, "higher", "greater", "larger", "lower", "smaller", "less", "more"):
                for then, m in self.when(k):
                    if q := self.w(m, "than"):
                        for now, r in self.when(q):
                            if len(then.conds) == 1 and len(now.conds) == 1 and not then.measures and not now.measures:
                                yield Claim("more", self.at(i), self.to(r), None, lead, value=self.text(k - 1) not in ("lower", "smaller", "less"), other=((*base, *then.conds), (*base, *now.conds))), r
            for words, more in _each(((_GREATER, True), (_SMALLER, False))):
                if k := self.p(be, words):
                    for b, m in (*self.mass(k), *self.group(k, ())):
                        if not whole(b):
                            continue
                        pair = (base, (*b.conds, *b.meanings[0]))
                        if (q := self.w(m, ",")) and (first := next(self.value(q), None)) and (r := self.w(first[1], "compared with", "compared to", "against", "versus", "as against")):
                            if second := next(self.value(r), None):
                                yield Claim("more", self.at(i), self.to(second[1]), None, lead, value=more, other=(*pair, first[0], second[0])), second[1]
                        yield Claim("more", self.at(i), self.to(m), None, lead, value=more, other=pair), m

    def _took_in_more(self, i: int, lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "The account took in more U.S. dollars than it paid out"."""
        for _, j in self.party(i):
            sides = {"took in": _WAY_IN, "received": _WAY_IN, "paid out": _WAY_OUT, "sent": _WAY_OUT, "sent out": _WAY_OUT}
            for phrase, way in sides.items():
                if (k := self.p(j, (phrase,))) and (m := self.w(k, "more")):
                    money = self.w(m, "money", "u.s. dollars", "us dollars", "dollars", "funds", "in u.s. dollars", "in dollars", "than") or 0
                    if money and self.text(money - 1) == "than":
                        money -= 1
                    if money and (q := self.w(money, "than it", "than he", "than she", "than they")):
                        for other_phrase, other_way in sides.items():
                            if (r := self.p(q, (other_phrase,))) and other_way.value != way.value:
                                dollars = (Cond("currency", "USD"),) if "dollars" in " ".join(t.text for t in self.t[m:money]) else ()
                                yield Claim("more", self.at(i), self.to(r), None, lead, value=True, other=((way, *dollars), (other_way, *dollars))), r

    def _share_of(self, i: int) -> tuple[Decimal, bool | str, int] | None:
        i = self.w(i, "only", "just", "fully", "a full") or i
        near: bool | str = bool(k := self.p(i, _ABOUT) or self.p(i, _UNDER) or self.p(i, _OVER))
        if not k:
            for words, bound in _each(((_OVER_FAR, "over"), (_UNDER_FAR, "under"), (_AT_LEAST, "at_least"), (_AT_MOST, "at_most"))):
                if m := self.p(i, words):
                    near, k = bound, m
        j = k or i
        if self.kind(j) == "R":
            fact = self.t[j].fact
            assert fact is not None
            return fact.amount, near, j + 1
        for words, percent in _FRACTIONS:
            if m := self.p(j, words):
                return percent, near, m
        return None

    def _share(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "Cash made up about 94% of everything credited", "nearly three quarters of the money credited arrived by wire"."""
        found = self._share_of(i)
        if found is not None and (j := self.w(found[2], "of")):
            percent, near, _ = found
            for whole, k in (*self.mass(j), *self.group(j, done)):
                if whole.quant not in ("mass", "whole", "the", "every", "bare"):
                    continue
                be = self.p(k, _BE)
                part = replace(whole, quant="mass")
                for m, table in ((be, _PARTICIPLES), (k, _HAPPENED)):
                    if not m:
                        continue
                    for _, meaning, q in self.verb(m, table):
                        doing, method = meaning if isinstance(meaning, tuple) else (meaning, None)
                        for bits, r in self.adjuncts(q, left=3):
                            conds = self.settle(doing, method, bits, self.at(m), self.to(q)) if doing != "light" else bits.conds
                            if conds:
                                yield Claim("share", self.at(i), self.to(r), replace(part, conds=(*part.conds, *lead.conds)), replace(bits, conds=conds), value=(percent, near)), r
                if be and (m := self.w(be, "cash", "in cash", "made in cash")):
                    yield Claim("share", self.at(i), self.to(m), replace(part, conds=(*part.conds, *lead.conds)), Bits((Cond("method", CASH_KINDS, self.at(be), self.to(m)),)), value=(percent, near)), m
                if (m := self.w(k, "moved in", "moved through", "was sent in", "went out in", "came from", "was in")) :
                    for inner, r in self.group(m, done):
                        yield Claim("share", self.at(i), self.to(r), replace(part, conds=(*part.conds, *lead.conds)), other=inner, value=(percent, near)), r
        for source in (self.mass, lambda x: self.group(x, done)):
            for part, j in source(i):
                if (k := self.p(j, _MADE_UP)) and (stated := self._share_of(k)) is not None and (m := self.w(stated[2], "of")):
                    beside = self.p(j, _EQUALED) == k
                    for whole, q in (*self.mass(m), *self.group(m, done)):
                        if whole.quant in ("mass", "whole", "the", "every", "bare"):
                            yield Claim("share", self.at(i), self.to(q), replace(whole, quant="mass", conds=(*whole.conds, *lead.conds)), other=part, value=(stated[0], stated[1], beside)), q

    def _of_which(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "Of the 19 transfers, 11 were sent by Calloway Ridge"."""
        if j := self.w(i, "of", "among"):
            for whole, k in self.group(j, done):
                if whole.quant in ("the", "every") and (m := self.w(k, ",")) and self.p(m, ("the",)) and self.p(m + 1, _LARGEST + _SMALLEST + _FIRST + _LAST):
                    about = Claim("rows", self.at(i), self.to(k), whole)
                    for group, q in self.group(m, (about,)):
                        if group.pick:
                            yield from self._said_of_group(group, q, (about,), lead)
                if whole.quant in ("the", "every") and (m := self.w(k, ",")):
                    first = Claim("rows", self.at(i), self.to(k), self._framed(whole, lead), value="whole")
                    if (found := self.number(m)) and (be := self.p(found[1], _BE)):
                        part = replace(whole, quant="count", number=found[0], start=self.at(m), whole=None, det=(self.at(m), self.to(found[1])))
                        for claim, q in self._after_be(self._framed(part, lead), be, done, lead, i):
                            yield Claim("all", self.at(i), self.to(q), part, other=(first, claim)), q
                    elif found is not None:  # "Of the six incoming payments, two came from Ivo Castellan"
                        part = replace(whole, quant="count", number=found[0], start=self.at(m), whole=None, head=(self.at(m), self.to(found[1])), det=(self.at(m), self.to(found[1])))
                        for claim, q in self._active(self._framed(part, lead), found[1], done, lead):
                            yield Claim("all", self.at(i), self.to(q), part, other=(first, claim)), q

    def _of_the_sum(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "Of the $335,025.00 received, $282,500.00 came from Oriel Bay Holdings Ltd"."""
        if (j := self.w(i, "of the", "out of the", "from the")) and self.kind(j) == "M":
            for whole, k in self.value(j):
                for bits, m in self.participle(k):
                    if not bits.conds or bits.measures or bits.lists or whole.bound or not (q := self.w(m, ",")):
                        continue
                    everything = Group(self.at(i), self.to(m), "mass", conds=bits.conds, label="transaction", head=(self.at(j), self.to(m)), det=(self.at(i), self.to(j)), mass=True)
                    first = Claim("rows", self.at(i), self.to(m), self._framed(everything, lead), Bits(measures=(Measure("total", whole, whole.start, whole.end),)))
                    for value, r in self.value(q):
                        for claim, x in self._said_of_money(value, r, lead + Bits(bits.conds), q, total=True):
                            yield Claim("all", self.at(i), self.to(x), None, other=(first, claim)), x

    def _never(self, i: int, done: Sequence[Claim], lead: Bits) -> Iterator[tuple[Claim, int]]:
        """ "At no point did a cash withdrawal exceed $9,000"."""
        if j := self.w(i, "at no point did", "at no time did", "never did", "in no case did"):
            for group, k in self.group(j, done):
                if group.quant in ("a", "any"):
                    yield from self._active(self._framed(replace(group, quant="no"), lead), k, done, lead)

    def _summary_line(self, i: int, lead: Bits) -> Iterator[tuple[Claim, int]]:
        """A line of a summary, as FinCEN's sample writes them: "Total deposits: 31 cash deposits", "Average deposit: $9,508", "Range: $8,700 - $9,900"."""
        start = self.at(i)
        base = self.inherited

        def said(group: Group, measure: Measure, m: int) -> Iterator[tuple[Claim, int]]:
            m = self.w(m, ")") or m
            if self.is_end(m):
                period = (self.inherited_period,) if self.inherited_period is not None and not any(c.kind == "day" for c in (*group.conds, *lead.conds)) else ()
                whole = replace(group, start=start, quant="bare", number=None, whole=None, pick="", plural=True, bits=Bits(), det=(-1, -1), head=(start, self.to(m)))
                yield Claim("rows", start, self.to(m), whole, Bits((*lead.conds, *period), (measure,))), m

        def groups(j: int) -> Iterator[tuple[Group, int]]:
            """The set a line speaks of: the one it names, or else the one the lines above are about."""
            for conds, meanings, _, label, head, m in self.nominal(j, ()):
                if m > j:
                    yield Group(start, self.to(m), "bare", conds=conds, meanings=meanings, label=label, head=head), m
            if base is not None and (m := self.w(j, "amount", "value", "size", "amounts", "deposit amount", "transaction amount", "wire amount", "withdrawal amount") or (j if self.text(j) in (":", "-") else 0)):
                yield base, m

        for words, role in _each(((("total number of", "number of", "count of", "total"), "count"), (("total", "total amount of", "total value of", "combined", "aggregate", "sum of", "grand"), "total"), (("average", "mean", "the average"), "average"),
                                  (("range of", "range", "amount range", "deposit range", "amounts range", "range of amounts"), "range"))):
            j = self.p(i, words)
            for group, m in groups(j) if j else ():
                if not (k := self.w(m, ":", "-")):
                    continue
                if role == "count":
                    for named, q in self.group(k, ()):  # "Total deposits: 31 cash deposits"
                        if named.quant == "count" and self.is_end(q):
                            yield Claim("rows", start, self.to(q), replace(named, start=start, det=(start, max(named.det[1], self.to(k)))), lead), q
                    if (number := self.number(k)) is not None:
                        yield from said(group, Measure("count", number[0], start, self.to(number[1])), number[1])
                elif role == "range":
                    for low, q in self.value(k):
                        for high, r in self.value(self.w(q, "-", "to", "through") or self.n):
                            yield from said(group, Measure("range", (low, high), start, self.to(r)), r)
                else:
                    for value, q in self.value(k):
                        yield from said(group, Measure(role, value, start, self.to(q)), q)
        for conds, meanings, _, label, head, m in self.nominal(i, ()):  # "Cash deposit range: $8,500 - $9,900"
            if m > i and (k := self.w(self.w(m, "range", "amount range", "amounts range") or self.n, ":", "-")):
                for low, q in self.value(k):
                    for high, r in self.value(self.w(q, "-", "to", "through") or self.n):
                        yield from said(Group(start, self.to(m), "bare", conds=conds, meanings=meanings, label=label, head=head), Measure("range", (low, high), start, self.to(r)), r)
        for group, j in self.group(i, (), bare_ok=True):  # "Checks payable to Wilson: $47,000", "WIRE TRANSFERS (Total: $82,000)", "Cash deposits: 27, totaling $263,450"
            if group.quant != "bare" or j == i or not (k := self.w(j, ":", "(", "-")):
                continue
            k = self.w(k, "total :", "total", "total of") or k
            for value, q in self.value(k):
                yield from said(group, Measure("total", value, start, self.to(q)), q)
            if (number := self.number(k)) is not None:
                yield from said(group, Measure("count", number[0], start, self.to(number[1])), number[1])
                for value, q in self.value(self.w(number[1], ", totaling", "totaling", ",", "(", "for", ", for a total of") or self.n):
                    for claim, r in said(group, Measure("count", number[0], start, self.to(number[1])), q):
                        yield replace(claim, scope=claim.scope + Bits(measures=(Measure("total", value, value.start, self.to(q)),))), r

    def _party_line(self, i: int, lead: Bits) -> Iterator[tuple[Claim, int]]:
        """A line of a list about one party or branch: "XYZ Bank, Georgetown, Cayman Islands (5 wires, $145,000)", "Downtown Branch: 8 deposits"."""
        if self.kind(i) != "N" or (name := self.t[i].name) is None or name.key == HOME:
            return
        j = (self.p(i + 1, _PLACE_NOUNS) or i + 1) if name.place else i + 1
        conds: list[Cond] = [Cond("at" if name.place else "party", name, self.at(i), self.to(j))]
        while k := self.w(j, ","):
            if self.kind(k) == "C" and (fact := self.t[k].fact) is not None:
                conds.append(Cond("country", ((fact.word,), "party", False), self.at(j), self.to(k + 1)))
                j = k + 1
                continue
            said = k
            while self.kind(said) in ("w", "N") and set(name_words(self.text(said))) <= self.memo_words:
                said += 1
            if said == k:
                return
            conds.append(Cond("words", tuple(w for t in self.t[k:said] for w in name_words(t.text)), self.at(j), self.to(said)))
            j = said
        k = self.w(j, ":", "(", "-")
        for group, m in self.group(k, ()) if k else ():
            if group.quant not in ("count", "a", "bare", "no"):
                continue
            total: tuple[Measure, ...] = ()
            for value, q in self.value(self.w(m, ",", "totaling", ", totaling", "for", ", for a total of") or self.n):
                total, m = (Measure("total", value, value.start, self.to(q)),), q
                break
            m = self.w(m, ")") or m
            if self.is_end(m):
                yield Claim("rows", self.at(i), self.to(m), group, Bits((*lead.conds, *conds), total)), m

    def _fragment(self, i: int, lead: Bits) -> Iterator[tuple[Claim, int]]:
        """A line of a list: "June 6: $25,000 to Delmar Imports SA"."""
        yield from self._party_line(i, lead)
        yield from self._summary_line(i, lead)
        for entries, j in self.items(i):
            if self.is_end(j) and all(any(c.kind == "amount" for c in entry) for entry in entries) and (lead.conds or all(len(entry) > 1 for entry in entries)):
                base = self.inherited or Group(self.at(i), self.to(j), "bare", head=(self.at(i), self.to(j)))
                group = replace(base, start=self.at(i), end=self.to(j), quant="bare", number=None, whole=None, pick="", bits=Bits(), plural=True)
                yield Claim("rows", self.at(i), self.to(j), group, Bits(lead.conds, (), (Items(entries, self.at(i), self.to(j)),))), j
                return
        for conds, j in sorted(self.item(i), key=lambda x: -x[1]):
            if self.is_end(j) and len({c.kind for c in (*conds, *lead.conds)}) > 1:
                base = self.inherited or Group(self.at(i), self.to(j), "bare", head=(self.at(i), self.to(j)))
                period = (self.inherited_period,) if self.inherited_period is not None and not any(c.kind == "day" for c in (*conds, *lead.conds)) else ()
                group = replace(base, start=self.at(i), end=self.to(j), quant="a", number=None, whole=None, pick="", bits=Bits(), conds=(*base.conds, *period), plural=False)
                yield Claim("rows", self.at(i), self.to(j), group, Bits((*lead.conds, *conds))), j
                return

    # ── whole sentences ──

    def sentences(self) -> Iterator[tuple[Claim, ...]]:
        """Every reading that leaves no word over."""
        yield from (claims for claims, j in self._chain(0, ()) if self.is_end(j))

    def _chain(self, i: int, done: tuple[Claim, ...], link: Cond | None = None) -> Iterator[tuple[tuple[Claim, ...], int]]:
        for claim, j in self.clause(i, done):
            if link is not None:
                claim = _linked(claim, link)
            now = (*done, claim)
            yield now, j
            if len(now) < 6 and (k := self.p(j, _JOIN)):
                order = _JOIN_ORDER.get(self.words(j, k).replace(" ,", ","))
                yield from self._chain(k, now, Cond("order", order, self.at(j), self.to(k)) if order else None)
                if self.text(j) == "," and k > j + 1:
                    yield from self._chain(j + 1, now)


# ── No word may be dropped ───────────────────────────────────────────────────────────────────────

# Words that may stand in a confirmed sentence without having been compared, because they claim nothing. Everything else
# must lie inside something that was. Before adding a word here, ask what would be false if it were false.
_CLAIMS_NOTHING = frozenset(
    "a an the this that these those there here it its which who whose of to in on at by from for into onto with as and or was were is are be been being had has have did do does 's "
    "made conducted completed processed posted executed recorded noted observed identified listed performed initiated entered originated reviewed written placed presented captured registered "
    "transmitted shown seen found transacted booked cleared logged reported detected make happened occurred occur took place appear appears appeared went came go going fall fell falls dated showed "
    "account accounts period also again successfully additionally likewise both money funds activity assessed individual separate distinct numbered he she they him them their his her our while but".split()
) | frozenset(w for phrase in (*_OBSERVERS, *_OBSERVED) for w in phrase.split())
_CLAIMED_AS = {  # words that stand for a measure or a condition, which must then be there
    "average": "average", "averaged": "average", "averaging": "average", "mean": "average", "total": "total", "totals": "total", "combined": "total", "aggregate": "total", "followed": "rel",
    "each": "each",
}
_ASIDE = tuple(tuple(p.replace(",", " ").split()) for p in (*_MANNER, *_WHOLE_PERIOD, *_ALSO_NOTED, *_SHOWS, *_THERE, *_HOME, "in the amount of", "in the amounts of", "in amounts of", "in amounts", "for the amount of"))


def _spans(part: Any) -> Iterator[tuple[int, int]]:
    """Where in the text the compared parts of a claim stand."""
    if isinstance(part, Claim):
        if part.form not in ("rows", "money", "all"):
            yield part.start, part.end  # every word of these forms was asked for by name
        for inner in (part.group, part.scope, part.value, part.other):
            yield from _spans(inner)
    elif isinstance(part, Group):
        yield part.head
        yield part.det
        for inner in (part.conds, part.meanings, part.bits):
            yield from _spans(inner)
    elif isinstance(part, Bits):
        for inner in (part.conds, part.measures, part.lists):
            yield from _spans(inner)
    elif isinstance(part, (Cond, Measure, Items, Value)):
        yield part.start, part.end
        yield from _spans(part.items if isinstance(part, Items) else part.value if not isinstance(part, Value) else None)
    elif isinstance(part, Rel):
        yield from _spans(part.anchor)
    elif isinstance(part, (tuple, list)):
        for inner in part:
            yield from _spans(inner)


def _roles(part: Any) -> Iterator[str]:
    if isinstance(part, (Claim, Group, Bits)):
        if isinstance(part, Group) and part.quant == "every":
            yield "each"  # "were each for $1,450": it was asked of every one
        if isinstance(part, Claim) and part.form == "money" and part.value[1]:
            yield "total"  # "a total of $16,500 was withdrawn": compared as the sum
        for inner in (part.group, part.scope, part.value, part.other) if isinstance(part, Claim) else (part.conds, part.meanings, part.bits) if isinstance(part, Group) else (part.conds, part.measures, part.lists, "average" if part.average else ()):
            yield from _roles(inner)
    elif isinstance(part, (Cond, Measure)):
        yield part.kind if isinstance(part, Cond) else part.role
        if isinstance(part, Cond) and part.kind == "amount":
            yield "each"  # an amount as a condition is asked of every transaction of the set
        yield from _roles(part.value)
    elif isinstance(part, (tuple, list)):
        for inner in part:
            yield from _roles(inner)
    elif part == "average":
        yield "average"


def left_over(tokens: Sequence[Token], claims: Sequence[Claim]) -> list[Token]:
    """Words of a sentence that no compared part of its reading covers and that are not known to claim nothing."""
    covered = [(a, b) for claim in claims for a, b in _spans(claim) if a >= 0]
    roles = {role for claim in claims for role in _roles(claim)}
    bare = [t for t in tokens if t.kind not in ".,;:()!-\"'" and not any(a <= t.start and t.end <= b for a, b in covered)]
    out: list[Token] = []
    index = 0
    while index < len(bare):
        words = tuple(t.text for t in bare[index : index + 8])
        size = max((len(p) for p in _ASIDE if words[: len(p)] == p), default=0)
        if not size and words[0] not in _CLAIMS_NOTHING and _CLAIMED_AS.get(words[0]) not in roles:
            out.append(bare[index])
        index += size or 1
    return out


def _linked(claim: Claim, link: Cond) -> Claim:
    """The claim, said to come after (or before) the one it is joined to."""
    if claim.form == "all" and isinstance(claim.other, tuple) and claim.other and isinstance(claim.other[0], Claim):
        return replace(claim, other=(_linked(claim.other[0], link), *claim.other[1:]))
    return replace(claim, scope=claim.scope + Bits((link,)))


def start_of(tokens: Sequence[Token], i: int) -> int:
    return tokens[i].start


def nested_which(tokens: Sequence[Token], start: int) -> bool:
    """Whether a set begins with "two of which": then something must still be said about it."""
    first = next((i for i, t in enumerate(tokens) if t.start >= start), 0)
    return "which" in (t.text for t in tokens[first : first + 4])


def _joined_label(methods: Sequence[Cond], noun: str, label: str) -> str:
    kinds: frozenset[str] = methods[-1].value
    if noun in ("deposit", "withdrawal", "credit", "debit", "payment", "transfer", "purchase", "transaction"):
        front = (
            "ATM" if kinds == {"atm_withdrawal"} else "cash" if kinds == CASH_KINDS else "wire" if kinds == {"wire"} else "ACH" if kinds == {"ach"} else "check" if kinds == {"check"}
            else "card" if kinds == {"card"} else "branch cash" if kinds == {"cash_deposit", "cash_withdrawal"} else ""
        )
        return f"{front} {noun}".strip()
    return label
