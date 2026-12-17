"""PHI tokenization for data leaving the trusted network (Healthcare playbook step 1).

Patient names, identifiers (MRN), contact details, street address and
diagnosis codes are replaced with *format-preserving* tokens: digits stay
digits, letters stay letters of the same case, punctuation stays where it
was, and the length is unchanged, so downstream systems (CRM field
validation, joins on MRN) keep working. Dates of birth are cut to the year
(HIPAA Safe Harbor). Tokens are keyed HMAC-SHA256 derivations from the
customer's tokenization key (``connectors.keys``), deterministic per tenant
and field, and one-way: UECP never needs to reverse them.

Note: this is keyed pseudonymization, not NIST FF1/FF3-1 encryption. If a
customer needs to recover originals outside their network, use FF1 in their
HSM instead; the token format is the same.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import string
from typing import Any

from uecp.connectors.keys import Keyring, keyring_from_env

DIGITS, UPPER, LOWER = string.digits, string.ascii_uppercase, string.ascii_lowercase


class PhiTokenizer:
    def __init__(self, tenant_id: str, keyring: Keyring | None = None) -> None:
        self.tenant_id = tenant_id
        self.keyring = keyring or keyring_from_env()

    def token(self, field: str, value: str, keep_prefix: int = 0) -> str:
        if not value:
            return value
        key = self.keyring.key()
        msg = f"{self.tenant_id}\x1f{field}\x1f{value}".encode()
        stream = b""
        counter = 0
        while len(stream) < len(value):
            stream += hmac.new(key, msg + counter.to_bytes(4, "big"), hashlib.sha256).digest()
            counter += 1
        out = []
        for i, ch in enumerate(value):
            b = stream[i]
            if i < keep_prefix:
                out.append(ch)
            elif ch in DIGITS:
                out.append(DIGITS[b % 10])
            elif ch in UPPER:
                out.append(UPPER[b % 26])
            elif ch in LOWER:
                out.append(LOWER[b % 26])
            else:
                out.append(ch)
        return "".join(out)


# ------------------------------------------------------------------ FHIR R4
def redact_fhir(resource: dict[str, Any], tok: PhiTokenizer) -> tuple[dict[str, Any], list[str]]:
    """Tokenize PHI in a FHIR R4 Patient, Condition, Observation or Encounter."""
    r = copy.deepcopy(resource)
    fields: list[str] = []
    rt = r.get("resourceType")

    def sub(path: str, obj: dict[str, Any], key: str, field: str, keep: int = 0) -> None:
        v = obj.get(key)
        if isinstance(v, str) and v:
            obj[key] = tok.token(field, v, keep)
            fields.append(path)
        elif isinstance(v, list):
            obj[key] = [tok.token(field, x, keep) if isinstance(x, str) else x for x in v]
            fields.append(path)

    if rt == "Patient":
        for i, n in enumerate(r.get("name", [])):
            sub(f"name[{i}].family", n, "family", "name.family")
            sub(f"name[{i}].given", n, "given", "name.given")
            if "text" in n:
                sub(f"name[{i}].text", n, "text", "name.text")
        for i, ident in enumerate(r.get("identifier", [])):
            sub(f"identifier[{i}].value", ident, "value", f"identifier:{ident.get('system', '')}")
        for i, t in enumerate(r.get("telecom", [])):
            sub(f"telecom[{i}].value", t, "value", f"telecom:{t.get('system', '')}")
        for i, a in enumerate(r.get("address", [])):
            sub(f"address[{i}].line", a, "line", "address.line")
            sub(f"address[{i}].city", a, "city", "address.city")
            if a.get("postalCode"):
                # Safe Harbor keeps the first 3 digits of a ZIP code.
                sub(f"address[{i}].postalCode", a, "postalCode", "address.postalCode", keep=3)
        if isinstance(r.get("birthDate"), str) and len(r["birthDate"]) > 4:
            r["birthDate"] = r["birthDate"][:4]
            fields.append("birthDate")
    if rt in ("Condition", "Observation", "Encounter", "Procedure"):
        subj = r.get("subject") or r.get("patient")
        if isinstance(subj, dict) and isinstance(subj.get("reference"), str):
            kind, _, pid = subj["reference"].partition("/")
            subj["reference"] = f"{kind}/{tok.token('patient.id', pid)}"
            fields.append("subject.reference")
            subj.pop("display", None)
        for i, c in enumerate((r.get("code") or {}).get("coding", [])):
            sub(f"code.coding[{i}].code", c, "code", f"code:{c.get('system', '')}")
            if "display" in c:
                c["display"] = "[redacted]"
                fields.append(f"code.coding[{i}].display")
        if "text" in (r.get("code") or {}):
            r["code"]["text"] = "[redacted]"
            fields.append("code.text")
    if "id" in r and rt == "Patient":
        r["id"] = tok.token("patient.id", r["id"])
        fields.append("id")
    if "text" in r and isinstance(r["text"], dict):
        r["text"] = {"status": "empty", "div": '<div xmlns="http://www.w3.org/1999/xhtml"></div>'}
        fields.append("text")
    return r, fields


# ----------------------------------------------------------------- HL7 v2.x
# segment -> {field number: (label, keep_prefix)}; components are tokenized one by one.
HL7_PHI = {
    "PID": {
        2: ("pid.id", 0),
        3: ("pid.mrn", 0),
        4: ("pid.alt_id", 0),
        5: ("pid.name", 0),
        9: ("pid.alias", 0),
        11: ("pid.address", 0),
        13: ("pid.phone_home", 0),
        14: ("pid.phone_work", 0),
        18: ("pid.account", 0),
        19: ("pid.ssn", 0),
    },
    "NK1": {2: ("nk1.name", 0), 4: ("nk1.address", 0), 5: ("nk1.phone", 0)},
    "DG1": {3: ("dg1.code", 0), 4: ("dg1.description", 0)},
}


# Data types whose components are not all PHI.
HL7_TYPES = {
    ("PID", 2): "CX",
    ("PID", 3): "CX",
    ("PID", 4): "CX",
    ("PID", 18): "CX",
    ("PID", 11): "XAD",
    ("NK1", 4): "XAD",
    ("DG1", 3): "CWE",
}


def redact_hl7(message: str, tok: PhiTokenizer) -> tuple[str, list[str]]:
    """Tokenize PHI in PID, NK1 and DG1 segments; cut PID-7 date of birth to the year."""
    seg_sep = "\r" if "\r" in message else "\n"
    out, fields = [], []
    comp = "^"
    for seg in message.split(seg_sep):
        if seg.startswith("MSH") and len(seg) > 4:
            comp = seg[4]
        parts = seg.split("|")
        name = parts[0]
        rules = HL7_PHI.get(name, {})
        for idx, (label, keep) in rules.items():
            if idx < len(parts) and parts[idx]:
                comps = parts[idx].split(comp)
                kind = HL7_TYPES.get((name, idx))
                for i, c in enumerate(comps):
                    if kind == "CX" and i > 0:
                        continue  # keep assigning authority and identifier type codes
                    if kind == "CWE":
                        # code ^ text ^ coding system (repeated for the alternate code)
                        if i % 3 == 0:
                            comps[i] = tok.token(label, c)
                        elif i % 3 == 1 and c:
                            comps[i] = "REDACTED"
                        continue
                    if kind == "XAD":
                        if i in (0, 1, 2):
                            comps[i] = tok.token(f"{label}.{i}", c)
                        elif i == 4:  # ZIP: Safe Harbor keeps the first 3 digits
                            comps[i] = tok.token(f"{label}.zip", c, 3)
                        continue  # state and country are not identifying
                    comps[i] = tok.token(label, c, keep)
                parts[idx] = comp.join(comps)
                fields.append(f"{name}-{idx}")
        if name == "PID" and len(parts) > 7 and len(parts[7]) > 4:
            parts[7] = parts[7][:4]
            fields.append("PID-7")
        out.append("|".join(parts))
    return seg_sep.join(out), fields
