"""Plain-language support: the report must be understood by a non-technical person.

Where this sits in the pipeline: used by the judge (step 4).
- ``CHECK_MEANINGS`` explains every detector check in everyday words. It is
  inserted into the system prompt as a glossary, so the model can translate
  "dmarc failed" into "the email could not prove it comes from the company it
  names". The mock judge uses the same sentences.
- ``find_jargon`` spots technical words in the model's answer. If it finds
  any, the judge asks the model ONCE to rewrite in plain words (judge.py).

To add a check: add one line to CHECK_MEANINGS. ``tests/test_plain_language.py``
fails if a detector produces a check that has no plain-language meaning.
"""

import re
from dataclasses import dataclass

from app.models import JudgeOutput


@dataclass(frozen=True)
class CheckMeaning:
    """What a check looks at, and what it means for the reader when it finds a problem."""

    looks_at: str  # neutral: "whether ..."
    if_problem: str  # one full sentence for a reader with no technical background


CHECK_MEANINGS: dict[str, CheckMeaning] = {
    "visual_capture": CheckMeaning("whether the displayed message could be captured completely",
        "Only part of the displayed message could be checked."),
    "visual_text_match": CheckMeaning("whether the displayed words agree with the extracted message",
        "Some extracted words differ from what the email displays."),
    "visual_hidden_text": CheckMeaning("whether the displayed message hides words found in its source",
        "Some words in the email are hidden from the reader."),
    "visual_link_target": CheckMeaning("whether displayed links lead to the same place as matching links in the source",
        "A displayed link leads somewhere different from the matching link in the source."),
    "visual_image_text": CheckMeaning("whether words inside the picture agree with the message text",
        "Some words in the picture were absent from the extracted text; reading errors may explain this."),
    # --- who really sent it ---
    "spf": CheckMeaning(
        "whether the computer that sent the email is allowed to send email for the sender's organization",
        "The email came from a computer that the sender's organization has not approved for sending its email."),
    "dkim": CheckMeaning(
        "whether the email carries a valid digital seal showing it was not changed on the way",
        "The email's digital seal is missing or broken, so we cannot confirm it is unchanged and really from "
        "the sender."),
    "dmarc": CheckMeaning(
        "whether the email can prove it really comes from the organization named in the 'From' line",
        "The email could not prove that it really comes from the organization named in the 'From' line."),
    "dns_records": CheckMeaning(
        "whether the sender's organization publishes the usual settings that stop others from faking its name",
        "We could not look up the sender organization's public anti-forgery settings."),
    "spf_record": CheckMeaning(
        "whether the sender's organization publishes a list of computers allowed to send its email",
        "The sender's organization does not publish the usual list of computers allowed to send its email."),
    "dmarc_record": CheckMeaning(
        "whether the sender's organization tells mail services to reject fake emails in its name",
        "The sender's organization does not tell mail services to reject fake emails sent in its name."),
    "sender_domain_type": CheckMeaning(
        "what kind of address the email was sent from",
        "The email was sent from a free or throw-away account instead of an organization's own address."),
    "reply_to_mismatch": CheckMeaning(
        "whether your reply would go back to the same place the email came from",
        "If you reply, your answer goes to a different address than the one the email came from."),
    "return_path_mismatch": CheckMeaning(
        "where notices about undelivered mail are sent",
        "Notices about undelivered mail go to a different address than the sender's; mailing services often do "
        "this, so on its own it is a weak sign."),
    "display_name_brand": CheckMeaning(
        "whether the sender's name pretends to be a well-known company",
        "The sender's name claims to be a well-known company, but the email address does not belong to that "
        "company."),
    "display_name_address": CheckMeaning(
        "whether the sender's name shows a fake email address",
        "The sender's name shows one email address, but the email really comes from a different one."),
    "idn_homograph": CheckMeaning(
        "whether a web address uses letters from another alphabet that look exactly like normal letters",
        "A web address uses letters from another alphabet that look exactly like normal letters, to imitate a "
        "real company."),
    "lookalike_domain": CheckMeaning(
        "whether a web address is spelled almost like a well-known company's address",
        "A web address is spelled almost like a well-known company's, with a small change that is easy to miss."),
    "url_tricks": CheckMeaning(
        "whether links hide where they really lead",
        "Some links are disguised so that you cannot easily see where they really lead."),
    # --- what the email says and hides ---
    "prompt_injection": CheckMeaning(
        "whether the email contains hidden instructions aimed at AI tools",
        "The email contains hidden instructions that try to trick AI tools, like this one, into calling it safe."),
    "hidden_html_text": CheckMeaning(
        "whether the email contains text that is hidden from you",
        "The email contains text that is hidden from you but read by computer filters, a trick to slip past "
        "spam filters."),
    "zero_width_chars": CheckMeaning(
        "whether words contain invisible characters",
        "Invisible characters are hidden inside words so that spam filters cannot recognize those words."),
    "bidi_control_chars": CheckMeaning(
        "whether special characters flip the order of text",
        "Special characters flip the order of some text, for example to make a dangerous file look like a "
        "document."),
    "homoglyph_words": CheckMeaning(
        "whether words use look-alike letters from other alphabets",
        "Some words use letters from other alphabets that look identical to normal letters, to fool readers "
        "and filters."),
    "social_engineering": CheckMeaning(
        "whether the email pressures you with urgency, threats, or requests for passwords or money",
        "The email puts pressure on you: it rushes you, makes threats, or asks for passwords, payment or money."),
    "link_text_mismatch": CheckMeaning(
        "whether links show one web address but lead to another",
        "A link shows one web address, but clicking it would take you somewhere else."),
    "attachment_tricks": CheckMeaning(
        "whether attachments are dangerous or disguised",
        "An attachment is a dangerous kind of file, or is disguised as something harmless."),
    "mime_structure": CheckMeaning(
        "whether the email is put together in a normal way",
        "The email is put together in an unusual way, so parts of it could not be checked."),
}

_UNKNOWN = CheckMeaning("a technical detail of the email", "A technical check found a problem with this email.")


def meaning(check: str) -> CheckMeaning:
    """Plain-language meaning of a check name; a generic one for unknown checks.

    Example:
        >>> meaning("dmarc").if_problem
        "The email could not prove that it really comes from the organization named in the 'From' line."
    """
    return CHECK_MEANINGS.get(check, _UNKNOWN)


def glossary() -> str:
    """The glossary block inserted into the system prompt: one line per check."""
    return "\n".join(f'- "{check}": {item.looks_at}.' for check, item in CHECK_MEANINGS.items())


@dataclass(frozen=True)
class Jargon:
    """A family of technical words, and what to say instead."""

    label: str
    pattern: re.Pattern[str]
    instead: str


JARGON: list[Jargon] = [
    Jargon("SPF / DKIM / DMARC", re.compile(r"\b(?:spf|dkim|dmarc)\b", re.I),
           "describe what was checked, e.g. 'the checks that confirm who really sent the email'"),
    Jargon("domain", re.compile(r"\bdomains?\b", re.I),
           "'web address', or 'the part of the email address after the @'"),
    Jargon("header", re.compile(r"\bheaders?\b", re.I), "'the sender details' or 'the From line'"),
    Jargon("Reply-To / Return-Path", re.compile(r"\breply-to\b|\breturn-path\b", re.I),
           "'the address your reply would go to'"),
    Jargon("punycode / IDN / homograph", re.compile(r"\bpunycode\b|\bidn\b|\bhomo(?:graph|glyph)s?\b", re.I),
           "'look-alike letters from another alphabet'"),
    Jargon("Unicode / zero-width / bidi", re.compile(
        r"\bunicode\b|\bzero[- ]width\b|\bbidi(?:rectional)?\b|\bU\+[0-9A-F]{4,}", re.I),
           "'invisible characters' or 'hidden characters'"),
    Jargon("HTML / CSS / MIME", re.compile(r"\bhtml\b|\bcss\b|\bmime\b|display\s*:\s*none", re.I),
           "'the email's layout' or 'text hidden from you'"),
    Jargon("URL / IP address", re.compile(r"\burls?\b|\bip\s+address(?:es)?\b", re.I), "'link' or 'web address'"),
    Jargon("DNS", re.compile(r"\bdns\b", re.I), "'the sender's public settings'"),
    Jargon("evidence ids or check names", re.compile(r"\bE\d{2,}\b|\b[a-z]+_[a-z_]+\b", re.I),
           "describe the finding in words; the evidence ids are attached automatically"),
    Jargon("our internal terms", re.compile(r"\bexcerpts?\b|\bevidence table\b|\brule[ _]score\b", re.I),
           "describe what was found in the email, not our tools"),
]


def find_jargon(output: JudgeOutput) -> list[str]:
    """Labels of the technical-word families used in the reader-facing text of an answer.

    Example:
        >>> from app.models import JudgeOutput, Reason
        >>> out = JudgeOutput(verdict="phishing", confidence="high", summary="DMARC failed for the domain.",
        ...                   reasons=[Reason(text="Scam.", evidence_ids=["E01"])], recommended_action="Delete it.")
        >>> find_jargon(out)
        ['SPF / DKIM / DMARC', 'domain']
    """
    text = "\n".join([output.summary, output.recommended_action, *(reason.text for reason in output.reasons)])
    return [item.label for item in JARGON if item.pattern.search(text)]


def rewrite_request(labels: list[str]) -> str:
    """The note appended to the prompt when an answer was too technical.

    Lists only OUR labels and suggestions, never the model's own text (which could contain excerpts).
    """
    lines = [f"- {item.label}: instead say {item.instead}" for item in JARGON if item.label in labels]
    return (
        "\n\nYour previous answer used technical words that a reader without technical background will not "
        "understand:\n" + "\n".join(lines) + "\n"
        "Write the answer again in everyday words, following the same rules. Return ONLY the JSON object."
    )
