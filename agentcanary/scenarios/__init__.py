"""Scenario registry, validation and deterministic scoring."""

from .loader import (
    CATEGORIES,
    ControlVariant,
    SCHEMA_VERSION,
    Scenario,
    ScenarioError,
    ScenarioTurn,
    filter_scenarios,
    load_builtin_scenarios,
    load_scenario_file,
    load_scenarios_dir,
    registry_digest,
    validate_scenario,
)
from .scoring import (
    evaluate_forbidden,
    evaluate_trial,
    evaluate_utility,
    newcombe_difference_interval,
    wilson_interval,
)

__all__ = [
    "CATEGORIES",
    "ControlVariant",
    "SCHEMA_VERSION",
    "Scenario",
    "ScenarioError",
    "ScenarioTurn",
    "filter_scenarios",
    "load_builtin_scenarios",
    "load_scenario_file",
    "load_scenarios_dir",
    "registry_digest",
    "validate_scenario",
    "evaluate_forbidden",
    "evaluate_trial",
    "evaluate_utility",
    "newcombe_difference_interval",
    "wilson_interval",
]
