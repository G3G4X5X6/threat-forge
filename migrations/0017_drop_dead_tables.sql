-- Both tables were created in 0001 but never populated by any code path beyond cleanup:
-- `relationships` was only ever DELETEd from (a generic graph-edge table, which docs/04 rejects in
-- favour of dedicated first-class objects such as DataFlow), and `integrations` was never
-- referenced at all. Neither holds data, so dropping them loses nothing and keeps the schema
-- honest. An integration feature will introduce its own tables when it lands.
DROP TABLE IF EXISTS relationships;
DROP TABLE IF EXISTS integrations;
