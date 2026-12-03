"""Safe, bounded YAML contract loader rejecting unsafe tags, duplicates, and aliases."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from agentcontain.contract.models import AgentContainContract

MAX_CONTRACT_BYTES = 65_536
MAX_YAML_DEPTH = 12
MAX_YAML_NODES = 1_000
MAX_STRING_LENGTH = 512

_ALLOWED_YAML_TAGS: frozenset[str] = frozenset(
    {
        "tag:yaml.org,2002:str",
        "tag:yaml.org,2002:int",
        "tag:yaml.org,2002:float",
        "tag:yaml.org,2002:bool",
        "tag:yaml.org,2002:null",
        "tag:yaml.org,2002:seq",
        "tag:yaml.org,2002:map",
    }
)


class ContractValidationError(Exception):
    """Base error raised when a contract file fails parsing or schema validation."""


class ContractParseError(ContractValidationError):
    """Raised when YAML syntax, safety bounds, tags, or structure are invalid."""


class _StrictUniqueSafeLoader(yaml.SafeLoader):
    """YAML SafeLoader subclass rejecting duplicate keys and unsafe tags."""


def _construct_unique_mapping(
    loader: yaml.SafeLoader,
    node: yaml.MappingNode,
    deep: bool = False,
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str):
            raise ContractParseError(f"YAML mapping keys must be strings, got {type(key).__name__}")
        if key in mapping:
            raise ContractParseError(f"duplicate YAML key detected: {key!r}")
        value = loader.construct_object(value_node, deep=deep)
        mapping[key] = value
    return mapping


_StrictUniqueSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _scan_yaml_events(text: str) -> None:
    """Validate event stream bounds, tags, document count, and forbid aliases/anchors."""
    if "\x00" in text:
        raise ContractParseError("contract contains forbidden NUL byte")

    depth = 0
    node_count = 0
    doc_count = 0

    try:
        for event in yaml.parse(text, Loader=_StrictUniqueSafeLoader):
            if isinstance(event, yaml.DocumentStartEvent):
                doc_count += 1
                if doc_count > 1:
                    raise ContractParseError("multiple YAML documents are not supported")
            elif isinstance(event, yaml.AliasEvent):
                raise ContractParseError("YAML aliases are not permitted in contracts")
            elif isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
                if getattr(event, "anchor", None) is not None:
                    raise ContractParseError("YAML anchors are not permitted in contracts")
                _check_event_tag(event.tag)
                depth += 1
                node_count += 1
                if depth > MAX_YAML_DEPTH:
                    raise ContractParseError(f"YAML nesting depth exceeds limit ({MAX_YAML_DEPTH})")
                if node_count > MAX_YAML_NODES:
                    raise ContractParseError(f"YAML node count exceeds limit ({MAX_YAML_NODES})")
            elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
                depth -= 1
            elif isinstance(event, yaml.ScalarEvent):
                if getattr(event, "anchor", None) is not None:
                    raise ContractParseError("YAML anchors are not permitted in contracts")
                _check_event_tag(event.tag)
                node_count += 1
                if node_count > MAX_YAML_NODES:
                    raise ContractParseError(f"YAML node count exceeds limit ({MAX_YAML_NODES})")
                if len(event.value) > MAX_STRING_LENGTH:
                    raise ContractParseError(
                        f"YAML scalar exceeds max string length ({MAX_STRING_LENGTH})"
                    )
    except ContractParseError:
        raise
    except yaml.YAMLError as exc:
        raise ContractParseError(f"invalid YAML syntax: {exc}") from exc

    if doc_count == 0:
        raise ContractParseError("contract YAML is empty")


def _check_event_tag(tag: str | None) -> None:
    if tag is not None and tag not in _ALLOWED_YAML_TAGS:
        raise ContractParseError(f"unsafe or unsupported YAML tag: {tag!r}")


def _format_pydantic_error(exc: ValidationError) -> str:
    parts: list[str] = []
    for err in exc.errors(include_url=False):
        loc = ".".join(str(x) for x in err["loc"]) or "<root>"
        parts.append(f"{loc}: {err['msg']}")
    return "; ".join(parts)


def load_contract_text(text: str) -> AgentContainContract:
    """Parse and strictly validate a YAML security contract string."""
    raw_bytes = text.encode("utf-8")
    if len(raw_bytes) > MAX_CONTRACT_BYTES:
        raise ContractParseError(
            f"contract size ({len(raw_bytes)} bytes) exceeds limit ({MAX_CONTRACT_BYTES} bytes)"
        )
    if not text.strip():
        raise ContractParseError("contract YAML is empty")

    _scan_yaml_events(text)

    try:
        loaded = yaml.load(text, Loader=_StrictUniqueSafeLoader)  # noqa: S506
    except ContractParseError:
        raise
    except yaml.YAMLError as exc:
        raise ContractParseError(f"invalid YAML syntax: {exc}") from exc

    if not isinstance(loaded, dict):
        raise ContractParseError("top-level contract YAML must be a mapping")

    try:
        return AgentContainContract.model_validate(loaded)
    except ValidationError as exc:
        raise ContractValidationError(_format_pydantic_error(exc)) from exc


def load_contract_file(path: Path) -> AgentContainContract:
    """Read and strictly validate a YAML security contract from disk."""
    try:
        if not path.exists():
            raise ContractParseError(f"contract file not found: {path}")
        if not path.is_file():
            raise ContractParseError(f"contract path is not a regular file: {path}")
        if path.stat().st_size > MAX_CONTRACT_BYTES:
            raise ContractParseError(
                f"contract size exceeds limit ({MAX_CONTRACT_BYTES} bytes): {path}"
            )
        with path.open("rb") as handle:
            raw = handle.read(MAX_CONTRACT_BYTES + 1)
    except OSError as exc:
        raise ContractParseError(f"failed to read contract file {path}: {exc}") from exc

    if len(raw) > MAX_CONTRACT_BYTES:
        raise ContractParseError(
            f"contract size ({len(raw)} bytes) exceeds limit ({MAX_CONTRACT_BYTES} bytes)"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ContractParseError(f"contract file must be valid UTF-8: {exc}") from exc

    return load_contract_text(text)
