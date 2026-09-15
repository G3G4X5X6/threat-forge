# Validation Engine

Validation Rules are independent from Threat Rules.

Output levels:
- Error: model cannot safely be analyzed/published.
- Warning: suspicious or incomplete modeling.
- Info: improvement suggestion.

Examples:
- dangling flow
- missing source/target
- boundary inconsistency
- missing protocol
- externally exposed component without required metadata
- invalid taxonomy reference
- duplicate IDs
- invalid revision references

Validation is run before analysis and may also be run independently.
