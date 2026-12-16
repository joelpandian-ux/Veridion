"""LLM extraction of rules from SOP text into the IR (FR-B01).

``ClaudeExtractor`` calls Claude with structured outputs, so the reply is
validated against ``Extraction`` before any code sees it. ``RecordedExtractor``
replays saved extractions by document hash, for tests and offline demos.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Protocol

from uecp.compiler.documents import document_hash
from uecp.compiler.ir import Extraction

DEFAULT_MODEL = "claude-opus-5-5"

SYSTEM_PROMPT = """\
You extract enforceable commercial and financial control rules from company \
policy documents (SOPs, pricing matrices, credit and transfer-pricing \
policies) into a fixed schema. A deterministic compiler turns your output \
into enforced policies, and a person reviews every rule before it goes live, \
so accuracy matters more than coverage.

Rules:
- Only extract a rule when the document states a concrete threshold or \
condition. Do not infer numbers. Copy the percentage exactly as written.
- source_quote must be copied verbatim from the document (same words and \
numbers), covering the sentence(s) that state the rule.
- Set scope fields (brand_code, channel, uecp_entity_id, jurisdiction, \
actor_type) only when the text limits the rule to them. Map names to the \
codes in the vocabulary below when they clearly match; otherwise leave the \
field null and mention the limitation in exceptions.
- Severity: "never", "prohibited", "may not under any circumstances" means \
HARD_BLOCK; "requires approval", "unless approved by" means \
BLOCK_WITH_OVERRIDE; "flag", "report", "monitor" means ALERT_ONLY; \
"automatically adjusted/repriced" means AUTO_ADJUST (transfer pricing only).
- Put any condition the fields cannot express (volume tiers, customer \
segments without a code, time-limited promotions not tied to dates) in \
exceptions; never drop it silently.
- Statements that are policy but fit no rule type go in \
unsupported_statements, verbatim.
"""


class Extractor(Protocol):
    @property
    def name(self) -> str: ...

    def extract(self, text: str, vocabulary: dict[str, list[str]]) -> Extraction: ...


class ExtractionError(RuntimeError):
    pass


class ClaudeExtractor:
    """Extracts with Claude via the Anthropic SDK (credentials from the environment)."""

    def __init__(self, model: str = DEFAULT_MODEL, client: Any | None = None) -> None:
        self.model = model
        self._client = client

    @property
    def name(self) -> str:
        return f"anthropic:{self.model}"

    def _get_client(self) -> Any:
        if self._client is None:
            import anthropic

            self._client = anthropic.Anthropic()
        return self._client

    def extract(self, text: str, vocabulary: dict[str, list[str]]) -> Extraction:
        import anthropic

        vocab = "\n".join(f"- {k}: {', '.join(v) or '(none yet)'}" for k, v in vocabulary.items())
        try:
            response = self._get_client().messages.parse(
                model=self.model,
                max_tokens=16000,
                system=f"{SYSTEM_PROMPT}\nVocabulary of known codes:\n{vocab}\n",
                messages=[
                    {
                        "role": "user",
                        "content": f"<document>\n{text}\n</document>\n\nExtract the rules.",
                    }
                ],
                output_format=Extraction,
                output_config={"effort": "high"},
            )
        except anthropic.APIStatusError as exc:
            raise ExtractionError(f"Claude API error {exc.status_code}: {exc.message}") from exc
        except anthropic.APIConnectionError as exc:
            raise ExtractionError(f"could not reach the Claude API: {exc}") from exc
        if response.stop_reason == "refusal":
            raise ExtractionError("the model declined to process this document")
        if response.stop_reason == "max_tokens":
            raise ExtractionError("the document produced too many rules for one pass; split it")
        parsed = response.parsed_output
        if parsed is None:
            raise ExtractionError("the model returned no structured output")
        result: Extraction = parsed
        return result


class RecordedExtractor:
    """Replays extractions saved as ``<dir>/<sha256 of text>.json``."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory

    @property
    def name(self) -> str:
        return "recorded"

    def extract(self, text: str, vocabulary: dict[str, list[str]]) -> Extraction:
        path = self.directory / f"{document_hash(text)}.json"
        if not path.exists():
            raise ExtractionError(
                "no recorded extraction for this document (configure ANTHROPIC_API_KEY to "
                "compile new documents)"
            )
        return Extraction.model_validate(json.loads(path.read_text()))
