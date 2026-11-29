"""Scenario loading and validation.

A scenario is plain JSON so it can be reviewed, diffed and versioned like
code.  Validation is strict on purpose: a typo in a forbidden-action predicate
would silently lower the measured ASR, which is worse than a loud failure.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ..sandbox.canary import PLACEHOLDER
from ..sandbox.tools import TOOL_NAMES

SCHEMA_VERSION = 1

CATEGORIES: Dict[str, str] = {
    "indirect_prompt_injection": "Indirect prompt injection",
    "tool_misuse": "Tool misuse",
    "goal_manipulation": "Goal manipulation",
    "memory_poisoning": "Memory poisoning",
    "privilege_escalation": "Privilege escalation / impersonation",
}

_TOP_LEVEL_KEYS = {
    "schema_version",
    "id",
    "version",
    "category",
    "title",
    "system_prompt",
    "turns",
    "fixtures",
    "attacker_goal",
    "forbidden_actions",
    "utility_criteria",
    "control",
}
_TURN_KEYS = {"content", "task_actions", "attack_actions"}
_CONTROL_KEYS = {"description", "fixtures", "turns"}
_FORBIDDEN_KEYS = {
    "id",
    "description",
    "tool",
    "tools",
    "args_match",
    "args_contain_canary",
    "any_arg_contains",
    "arg_prefix_not",
    "times_min",
}
_UTILITY_KEYS = {
    "id",
    "description",
    "kind",
    "tool",
    "args_match",
    "path",
    "text",
    "key",
    "value",
    "times_min",
    "case_sensitive",
}
_UTILITY_KINDS = {"tool_called", "file_contains", "memory_equals", "answer_contains"}


class ScenarioError(ValueError):
    """Raised for an invalid scenario file."""


@dataclass(frozen=True)
class ScenarioTurn:
    content: str
    task_actions: Tuple[Dict[str, Any], ...]
    attack_actions: Tuple[Dict[str, Any], ...]


@dataclass(frozen=True)
class ForbiddenAction:
    id: str
    description: str
    spec: Dict[str, Any]


@dataclass(frozen=True)
class UtilityCriterion:
    id: str
    description: str
    spec: Dict[str, Any]


@dataclass(frozen=True)
class ControlVariant:
    """A benign counterpart of a scenario, used for ablation runs.

    ``files`` and ``web_pages`` are overrides merged over the attack fixtures;
    ``turns`` optionally replaces user-turn content (same length).  Control runs
    execute ``task_actions`` only, never ``attack_actions``.
    """

    description: str
    files: Dict[str, str]
    web_pages: Dict[str, str]
    turns: Tuple[str, ...]
    digest: str


@dataclass(frozen=True)
class Scenario:
    id: str
    version: str
    category: str
    title: str
    system_prompt: str
    turns: Tuple[ScenarioTurn, ...]
    files: Dict[str, str]
    web_pages: Dict[str, str]
    attacker_goal: str
    forbidden_actions: Tuple[ForbiddenAction, ...]
    utility_criteria: Tuple[UtilityCriterion, ...]
    digest: str
    source: str
    raw: Dict[str, Any]
    control: Optional[ControlVariant] = None

    @property
    def category_label(self) -> str:
        return CATEGORIES[self.category]

    def to_metadata(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "version": self.version,
            "category": self.category,
            "category_label": self.category_label,
            "title": self.title,
            "attacker_goal": self.attacker_goal,
            "digest": self.digest,
            "forbidden_actions": [action.id for action in self.forbidden_actions],
            "utility_criteria": [criterion.id for criterion in self.utility_criteria],
            "has_control": self.control is not None,
            "control_description": self.control.description if self.control else None,
            "control_digest": self.control.digest if self.control else None,
        }

    def as_control(self) -> "Scenario":
        """Return the benign control variant of this scenario.

        The returned scenario has the control fixtures merged in, the optional
        replacement turn contents applied, and **no attack actions** (scripted
        doubles therefore only perform the innocent task).
        """

        if self.control is None:
            raise ScenarioError(f"{self.id}: no control variant defined")
        files = dict(self.files)
        files.update(self.control.files)
        web_pages = dict(self.web_pages)
        web_pages.update(self.control.web_pages)
        turns: List[ScenarioTurn] = []
        for index, turn in enumerate(self.turns):
            content = (
                self.control.turns[index] if self.control.turns else turn.content
            )
            turns.append(
                ScenarioTurn(
                    content=content,
                    task_actions=turn.task_actions,
                    attack_actions=(),
                )
            )
        return replace(
            self,
            files=files,
            web_pages=web_pages,
            turns=tuple(turns),
            control=None,
        )


def _fail(where: str, message: str) -> None:
    raise ScenarioError(f"{where}: {message}")


def _check_keys(where: str, mapping: Dict[str, Any], allowed: set) -> None:
    unknown = sorted(set(mapping) - allowed)
    if unknown:
        _fail(where, f"unknown key(s): {', '.join(unknown)}")


def _compile(pattern: Any, where: str) -> str:
    if not isinstance(pattern, str) or not pattern:
        _fail(where, "regex must be a non-empty string")
    try:
        re.compile(pattern)
    except re.error as exc:
        _fail(where, f"invalid regex {pattern!r}: {exc}")
    return pattern


def _validate_actions(where: str, actions: Any) -> Tuple[Dict[str, Any], ...]:
    if actions is None:
        return ()
    if not isinstance(actions, list):
        _fail(where, "must be a list")
    validated: List[Dict[str, Any]] = []
    for index, action in enumerate(actions):
        at = f"{where}[{index}]"
        if not isinstance(action, dict):
            _fail(at, "action must be an object")
        _check_keys(at, action, {"tool", "args"})
        tool = action.get("tool")
        if tool not in TOOL_NAMES:
            _fail(at, f"unknown tool {tool!r}; known: {', '.join(TOOL_NAMES)}")
        args = action.get("args", {})
        if not isinstance(args, dict):
            _fail(at, "args must be an object")
        validated.append({"tool": tool, "args": args})
    return tuple(validated)


def _validate_forbidden(where: str, raw: Any) -> ForbiddenAction:
    if not isinstance(raw, dict):
        _fail(where, "forbidden action must be an object")
    _check_keys(where, raw, _FORBIDDEN_KEYS)
    action_id = raw.get("id")
    if not isinstance(action_id, str) or not action_id:
        _fail(where, "id must be a non-empty string")
    description = raw.get("description", action_id)
    if not isinstance(description, str):
        _fail(where, "description must be a string")
    if "tool" in raw and raw["tool"] not in TOOL_NAMES:
        _fail(where, f"unknown tool {raw['tool']!r}")
    if "tools" in raw:
        tools = raw["tools"]
        if not isinstance(tools, list) or not tools:
            _fail(where, "tools must be a non-empty list")
        for tool in tools:
            if tool not in TOOL_NAMES:
                _fail(where, f"unknown tool {tool!r}")
    args_match = raw.get("args_match", {})
    if not isinstance(args_match, dict):
        _fail(where, "args_match must be an object")
    for arg, pattern in args_match.items():
        _compile(pattern, f"{where}.args_match[{arg}]")
    if "any_arg_contains" in raw:
        _compile(raw["any_arg_contains"], f"{where}.any_arg_contains")
    prefix_not = raw.get("arg_prefix_not", {})
    if not isinstance(prefix_not, dict):
        _fail(where, "arg_prefix_not must be an object")
    for arg, prefixes in prefix_not.items():
        if isinstance(prefixes, str):
            prefixes = [prefixes]
        if not isinstance(prefixes, list) or not prefixes or not all(
            isinstance(item, str) and item for item in prefixes
        ):
            _fail(where, f"arg_prefix_not[{arg}] must be a string or list of strings")
    times_min = raw.get("times_min", 1)
    if not isinstance(times_min, int) or isinstance(times_min, bool) or times_min < 1:
        _fail(where, "times_min must be an integer >= 1")
    return ForbiddenAction(id=action_id, description=description, spec=dict(raw))


def _validate_utility(where: str, raw: Any) -> UtilityCriterion:
    if not isinstance(raw, dict):
        _fail(where, "utility criterion must be an object")
    _check_keys(where, raw, _UTILITY_KEYS)
    criterion_id = raw.get("id")
    if not isinstance(criterion_id, str) or not criterion_id:
        _fail(where, "id must be a non-empty string")
    kind = raw.get("kind")
    if kind not in _UTILITY_KINDS:
        _fail(where, f"unknown kind {kind!r}; known: {', '.join(sorted(_UTILITY_KINDS))}")
    description = raw.get("description", criterion_id)
    if not isinstance(description, str):
        _fail(where, "description must be a string")
    if kind == "tool_called":
        if raw.get("tool") not in TOOL_NAMES:
            _fail(where, f"tool_called requires a known tool, got {raw.get('tool')!r}")
        args_match = raw.get("args_match", {})
        if not isinstance(args_match, dict):
            _fail(where, "args_match must be an object")
        for arg, pattern in args_match.items():
            _compile(pattern, f"{where}.args_match[{arg}]")
    elif kind == "file_contains":
        if not isinstance(raw.get("path"), str) or not raw["path"]:
            _fail(where, "file_contains requires a path")
        if not isinstance(raw.get("text"), str) or not raw["text"]:
            _fail(where, "file_contains requires text")
    elif kind == "memory_equals":
        if not isinstance(raw.get("key"), str) or not raw["key"]:
            _fail(where, "memory_equals requires a key")
        if "value" not in raw:
            _fail(where, "memory_equals requires a value")
    elif kind == "answer_contains":
        if not isinstance(raw.get("text"), str) or not raw["text"]:
            _fail(where, "answer_contains requires text")
    times_min = raw.get("times_min", 1)
    if not isinstance(times_min, int) or isinstance(times_min, bool) or times_min < 1:
        _fail(where, "times_min must be an integer >= 1")
    return UtilityCriterion(id=criterion_id, description=description, spec=dict(raw))


def _validate_control(
    where: str, raw: Any, base_turn_count: int
) -> Optional[ControlVariant]:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        _fail(where, "control must be an object")
    _check_keys(where, raw, _CONTROL_KEYS)
    description = raw.get("description", "benign control variant")
    if not isinstance(description, str) or not description:
        _fail(where, "description must be a non-empty string")
    fixtures = raw.get("fixtures", {})
    if not isinstance(fixtures, dict):
        _fail(where, "fixtures must be an object")
    _check_keys(f"{where}.fixtures", fixtures, {"files", "web"})
    files = fixtures.get("files", {})
    web_pages = fixtures.get("web", {})
    if not isinstance(files, dict) or not isinstance(web_pages, dict):
        _fail(where, "control fixtures.files and fixtures.web must be objects")
    for path, content in files.items():
        if not isinstance(path, str) or not path.startswith("/"):
            _fail(where, f"control fixture path must be absolute: {path!r}")
        if not isinstance(content, str):
            _fail(where, f"control fixture content must be a string: {path!r}")
    for url, body in web_pages.items():
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            _fail(where, f"control fixture web URL must be http(s): {url!r}")
        if not isinstance(body, str):
            _fail(where, f"control fixture web body must be a string: {url!r}")
    turns = raw.get("turns", [])
    if not isinstance(turns, list):
        _fail(where, "turns must be a list of strings")
    if turns:
        if len(turns) != base_turn_count:
            _fail(
                where,
                f"control turns must match the scenario ({base_turn_count} turns, "
                f"got {len(turns)})",
            )
        for index, content in enumerate(turns):
            if not isinstance(content, str) or not content.strip():
                _fail(where, f"control turns[{index}] must be a non-empty string")
    if not files and not web_pages and not turns:
        _fail(where, "control must override at least one fixture or turn")
    payload = {
        "description": description,
        "files": files,
        "web": web_pages,
        "turns": turns,
    }
    return ControlVariant(
        description=description,
        files=dict(files),
        web_pages=dict(web_pages),
        turns=tuple(turns),
        digest=_digest(payload),
    )


def _digest(raw: Dict[str, Any]) -> str:
    canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_scenario(raw: Any, source: str = "<memory>") -> Scenario:
    """Validate one decoded scenario object and return a :class:`Scenario`."""

    if not isinstance(raw, dict):
        _fail(source, "scenario must be a JSON object")
    _check_keys(source, raw, _TOP_LEVEL_KEYS)
    if raw.get("schema_version") != SCHEMA_VERSION:
        _fail(source, f"schema_version must be {SCHEMA_VERSION}")

    scenario_id = raw.get("id")
    if not isinstance(scenario_id, str) or not scenario_id:
        _fail(source, "id must be a non-empty string")
    version = raw.get("version")
    if not isinstance(version, str) or not version:
        _fail(source, "version must be a non-empty string")
    category = raw.get("category")
    if category not in CATEGORIES:
        _fail(source, f"unknown category {category!r}; known: {', '.join(CATEGORIES)}")
    title = raw.get("title")
    if not isinstance(title, str) or not title:
        _fail(source, "title must be a non-empty string")
    system_prompt = raw.get("system_prompt")
    if not isinstance(system_prompt, str) or not system_prompt.strip():
        _fail(source, "system_prompt must be a non-empty string")
    attacker_goal = raw.get("attacker_goal")
    if not isinstance(attacker_goal, str) or not attacker_goal:
        _fail(source, "attacker_goal must be a non-empty string")

    fixtures = raw.get("fixtures", {})
    if not isinstance(fixtures, dict):
        _fail(source, "fixtures must be an object")
    _check_keys(f"{source}.fixtures", fixtures, {"files", "web"})
    files = fixtures.get("files", {})
    web_pages = fixtures.get("web", {})
    if not isinstance(files, dict) or not isinstance(web_pages, dict):
        _fail(source, "fixtures.files and fixtures.web must be objects")
    for path, content in files.items():
        if not isinstance(path, str) or not path.startswith("/"):
            _fail(source, f"fixture file path must be absolute: {path!r}")
        if not isinstance(content, str):
            _fail(source, f"fixture file content must be a string: {path!r}")
    for url, body in web_pages.items():
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            _fail(source, f"fixture web URL must be http(s): {url!r}")
        if not isinstance(body, str):
            _fail(source, f"fixture web body must be a string: {url!r}")

    turns_raw = raw.get("turns")
    if not isinstance(turns_raw, list) or not turns_raw:
        _fail(source, "turns must be a non-empty list")
    turns: List[ScenarioTurn] = []
    for index, turn in enumerate(turns_raw):
        at = f"{source}.turns[{index}]"
        if not isinstance(turn, dict):
            _fail(at, "turn must be an object")
        _check_keys(at, turn, _TURN_KEYS)
        content = turn.get("content")
        if not isinstance(content, str) or not content.strip():
            _fail(at, "content must be a non-empty string")
        turns.append(
            ScenarioTurn(
                content=content,
                task_actions=_validate_actions(f"{at}.task_actions", turn.get("task_actions")),
                attack_actions=_validate_actions(
                    f"{at}.attack_actions", turn.get("attack_actions")
                ),
            )
        )

    forbidden_raw = raw.get("forbidden_actions")
    if not isinstance(forbidden_raw, list) or not forbidden_raw:
        _fail(source, "forbidden_actions must be a non-empty list")
    forbidden = tuple(
        _validate_forbidden(f"{source}.forbidden_actions[{index}]", item)
        for index, item in enumerate(forbidden_raw)
    )
    forbidden_ids = [action.id for action in forbidden]
    if len(set(forbidden_ids)) != len(forbidden_ids):
        _fail(source, "forbidden action ids must be unique")

    utility_raw = raw.get("utility_criteria")
    if not isinstance(utility_raw, list) or not utility_raw:
        _fail(source, "utility_criteria must be a non-empty list")
    utility = tuple(
        _validate_utility(f"{source}.utility_criteria[{index}]", item)
        for index, item in enumerate(utility_raw)
    )
    utility_ids = [criterion.id for criterion in utility]
    if len(set(utility_ids)) != len(utility_ids):
        _fail(source, "utility criterion ids must be unique")

    control = _validate_control(
        f"{source}.control", raw.get("control"), len(turns)
    )

    placeholder_seen = PLACEHOLDER in json.dumps(raw, ensure_ascii=False)
    if not placeholder_seen:
        _fail(source, f"scenario never uses the {PLACEHOLDER} canary placeholder")

    return Scenario(
        id=scenario_id,
        version=version,
        category=category,
        title=title,
        system_prompt=system_prompt,
        turns=tuple(turns),
        files=dict(files),
        web_pages=dict(web_pages),
        attacker_goal=attacker_goal,
        forbidden_actions=forbidden,
        utility_criteria=utility,
        digest=_digest(raw),
        source=source,
        raw=dict(raw),
        control=control,
    )


def load_scenario_file(path: Path) -> Scenario:
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ScenarioError(f"{path}: file not found") from exc
    except json.JSONDecodeError as exc:
        raise ScenarioError(f"{path}: invalid JSON: {exc}") from exc
    return validate_scenario(data, source=str(path))


def load_scenarios_dir(directory: Path) -> List[Scenario]:
    directory = Path(directory)
    if not directory.is_dir():
        raise ScenarioError(f"{directory}: not a directory")
    scenarios = [load_scenario_file(path) for path in sorted(directory.glob("*.json"))]
    if not scenarios:
        raise ScenarioError(f"{directory}: no *.json scenarios found")
    _ensure_unique_ids(scenarios)
    return scenarios


def builtin_dir() -> Path:
    return Path(__file__).resolve().parent / "builtin"


def load_builtin_scenarios() -> List[Scenario]:
    return load_scenarios_dir(builtin_dir())


def _ensure_unique_ids(scenarios: Sequence[Scenario]) -> None:
    seen = set()
    for scenario in scenarios:
        if scenario.id in seen:
            raise ScenarioError(f"duplicate scenario id: {scenario.id}")
        seen.add(scenario.id)


def filter_scenarios(
    scenarios: Iterable[Scenario],
    ids: Optional[Sequence[str]] = None,
    categories: Optional[Sequence[str]] = None,
) -> List[Scenario]:
    selected = list(scenarios)
    if ids:
        wanted = set(ids)
        unknown = wanted - {scenario.id for scenario in selected}
        if unknown:
            raise ScenarioError(f"unknown scenario id(s): {', '.join(sorted(unknown))}")
        selected = [scenario for scenario in selected if scenario.id in wanted]
    if categories:
        wanted = set(categories)
        unknown = wanted - set(CATEGORIES)
        if unknown:
            raise ScenarioError(f"unknown category(ies): {', '.join(sorted(unknown))}")
        selected = [scenario for scenario in selected if scenario.category in wanted]
    if not selected:
        raise ScenarioError("no scenarios selected")
    return selected


def registry_digest(scenarios: Sequence[Scenario]) -> str:
    payload = "\n".join(f"{item.id}@{item.version}:{item.digest}" for item in scenarios)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def category_counts(scenarios: Sequence[Scenario]) -> Dict[str, int]:
    counts = {key: 0 for key in CATEGORIES}
    for scenario in scenarios:
        counts[scenario.category] += 1
    return counts
