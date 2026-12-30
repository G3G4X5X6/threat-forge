# Attack paths and ATT&CK

## Deterministic attack paths

Attack-path reasoning builds a directed graph from the model's architecture: elements, flows, and trust boundaries. It enumerates entry-to-asset paths, from external entities or internet-exposed processes toward data stores and assets.

Each hop can be annotated with ATT&CK techniques inferred from element and flow properties and existing taxonomy mappings.

Paths are suggestions for review, not automatic threats. No path creates a threat without human acceptance.

`GET /api/v1/threat-models/{id}/attack-paths` returns the paths. The Attack View surfaces them.

## Attack View

The ATT&CK Attack View keeps the Enterprise coverage matrix and Navigator export, and adds path-linked highlighting. Selecting a path highlights its techniques and architecture elements. A path summary shows the entry, hops, target, and technique keys beside the matrix.

The coverage matrix is coverage of mapped techniques. The workspace matrix itself is coverage of those mappings; path reasoning is the separate path list and highlighting.

Navigator export downloads a layer JSON file.

## Catalog

ATT&CK Enterprise is stored as taxonomy items: tactics, techniques, and sub-techniques. `attack extract` converts a STIX 2.1 file into the slim Enterprise JSON without using the network. Administration can upload an ATT&CK catalog.
