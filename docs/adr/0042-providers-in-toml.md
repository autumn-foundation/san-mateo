# ADR 0042: Provider catalogs in TOML

- Status: Accepted
- Date: 2026-12-19

## Context

San Mateo reads provider definitions in the Nango `providers.yaml` format
(ADR 0001). This keeps Nango catalogs and Nango users working with no
change.

The rest of the San Mateo configuration is TOML: the `[san_mateo]` table
(ADR 0017), `Cargo.toml`, and the autumn-web and harvest config. An app
that adds one provider must write one YAML file next to its TOML files.
Rust users expect TOML.

## Decision

- A catalog can be TOML. It has the schema of the Nango format: one table
  for each provider, with the same keys. `alias`, `proxy`,
  `connection_config`, `inbound_webhook` and the other blocks have the
  same names and the same meaning.
- The TOML reader turns the TOML value into the YAML value, and then uses
  the YAML path: the same alias merge and the same lenient schema. Thus
  the two formats cannot drift. A TOML date or time becomes its text. TOML
  has no null, so an absent key is the only way to leave a field out.
- `Catalog::from_toml_str` and `Catalog::from_toml_file` read TOML.
  `Catalog::from_file` reads a file and chooses by the name: a `.toml`
  extension, in any case, gives TOML. Each other name gives YAML.
- Each place that takes a catalog file uses `from_file`: `catalog` in
  `[san_mateo]`, `SAN_MATEO_PROVIDERS_FILE`, the autumn-web
  `providers_file` and the Python `catalog` path. Python also gets
  `catalog_toml`, next to `catalog_yaml`.
- The built-in catalog stays YAML. It keeps the Nango format, so a line of
  it can go to or come from a Nango file.
- A test writes the full built-in catalog as TOML and reads it back. Each
  provider must be equal to the one from the YAML. Thus each field that
  the built-in catalog uses has a TOML form.

## Consequences

- A Nango file works with no change. A team can write its own providers
  in TOML.
- A YAML file with a `.toml` name now fails. Such a name is a mistake, so
  this is not a breaking change in practice. `from_yaml_file` still reads
  any name as YAML.
- Providers inline in the `[san_mateo]` table (for example
  `[san_mateo.providers.acme]`) are not part of this decision. The
  `catalog` key names a file. Inline providers are a possible later step.
