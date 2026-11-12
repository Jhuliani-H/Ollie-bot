"""Detector: From vs. Reply-To vs. Return-Path domain mismatches.

Where this sits: external detector.
- Reply-To decides where your answer goes. Scammers show a believable From but
  route replies to an inbox they control, often free webmail.
- Return-Path is the bounce address. Mailing services legitimately use their
  own bounce domains, so a mismatch there is only a low-severity warning.

A Reply-To on a different organization's domain is common for newsletters
(sent through a mailing service, replies to the author), so on its own it is
a warning; only free webmail replies count as a failure.
"""

from app.detectors.base import DetectorContext, Finding
from app.detectors.domains import FREEMAIL, org_domain
from app.parsing import ParsedEmail


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """Return a reply_to_mismatch row and (if there is a Return-Path) a return_path_mismatch row.

    Example:
        >>> from app.parsing import ParsedEmail, Address
        >>> email = ParsedEmail(sender=Address("", "ceo@corp.example", "corp.example"),
        ...                     reply_to=Address("", "ceo.corp@gmail.com", "gmail.com"))
        >>> detect(email, DetectorContext())[0].severity
        'high'
    """
    from_domain = email.sender.domain if email.sender else ""
    from_org = org_domain(from_domain) if from_domain else ""
    rows: list[Finding] = []

    reply_domain = email.reply_to.domain if email.reply_to else ""
    if not reply_domain:
        rows.append(Finding("external", "reply_to_mismatch", "pass", "low", 0.8,
                            "There is no Reply-To address, so replies go to the From address.", "header:Reply-To"))
    elif org_domain(reply_domain) == from_org:
        rows.append(Finding("external", "reply_to_mismatch", "pass", "low", 0.9,
                            "The Reply-To domain matches the From domain.", "header:Reply-To"))
    elif org_domain(reply_domain) in FREEMAIL and from_org not in FREEMAIL:
        rows.append(Finding("external", "reply_to_mismatch", "fail", "high", 0.85,
                            "Replies would go to a free webmail account instead of the sender's domain.",
                            "header:Reply-To", f"From domain: {from_domain} | Reply-To domain: {reply_domain}"))
    else:
        rows.append(Finding("external", "reply_to_mismatch", "warn", "low", 0.6,
                            "Replies would go to a different domain than the From address "
                            "(common for newsletters sent through a mailing service).",
                            "header:Reply-To", f"From domain: {from_domain} | Reply-To domain: {reply_domain}"))

    return_domain = email.return_path.domain if email.return_path else ""
    if return_domain and from_org:
        if org_domain(return_domain) == from_org:
            rows.append(Finding("external", "return_path_mismatch", "pass", "low", 0.8,
                                "The bounce address (Return-Path) uses the same domain as From.",
                                "header:Return-Path"))
        else:
            rows.append(Finding("external", "return_path_mismatch", "info", "low", 0.5,
                                "The bounce address (Return-Path) uses a different domain than From, "
                                "as mailing services commonly do.", "header:Return-Path",
                                f"From domain: {from_domain} | Return-Path domain: {return_domain}"))
    return rows
