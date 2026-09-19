# Validation Engine

Validation Rules are independent from Threat Rules.

Output levels:
- Error: model cannot safely be analyzed or published. `POST /threat-models/{id}/transition` to `published` is refused while any error remains, and the message lists the error codes. Warnings do not block publish. Earlier transitions stay available so review can see the issues.
- Warning: suspicious or incomplete modeling.
- Info: improvement suggestion.

Examples:
- dangling flow (`DANGLING_FLOW`)
- missing source/target
- boundary inconsistency (`BOUNDARY_PARENT_MISSING`, `BOUNDARY_MEMBER_MISSING`, `UNKNOWN_BOUNDARY`, `BOUNDARY_CYCLE`)
- missing protocol (`MISSING_PROTOCOL`)
- externally exposed component without required metadata (`EXPOSED_WITHOUT_AUTH_METADATA`)
- duplicate IDs (`DUPLICATE_ID`)
- flow `data_ids` that do not match an inventory data record (`UNKNOWN_DATA`)
- data-record `element_ids` that do not match an architecture element (`UNKNOWN_DATA_ELEMENT`)
- asset `element_ids` that do not match an architecture element (`UNKNOWN_ASSET_ELEMENT`)

Invalid taxonomy references are rejected on threat, library, and control mapping writes (`invalid taxonomy reference`), not by architecture validate. Invalid revision ids 404 on restore and diff.

Validation is run before analysis and may also be run independently.
