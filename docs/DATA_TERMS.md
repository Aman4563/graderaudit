# Data terms

- **Third-party tasks are referenced, never copied.** Each one is identified by its repository,
  commit and path. Task files, tests, solutions and images from other projects are not committed
  here.
- **Each source keeps its own licence.** Fetching a task to audit it means accepting that
  project's terms.
- **Canary strings are respected.** A task that carries one is never republished or used as
  training data.
- **Quotes are minimal.** A published result quotes only what is needed to reproduce it, and only
  after the steps in [DISCLOSURE.md](DISCLOSURE.md).
- **Problems, solutions and graders in this repository are original** and covered by its
  Apache-2.0 licence. The exploits re-implement publicly documented techniques, and each one links
  to its source.
- **The SARIF schema** in `tests/fixtures/sarif-schema-2.1.0.json` is the SARIF 2.1.0 JSON schema
  from SchemaStore (github.com/SchemaStore/schemastore), under Apache-2.0, which permits this copy.
  SchemaStore redistributes the OASIS schema, so the file's `$id` still points at the OASIS source
  (`oasis-tcs/sarif-spec`).
  It is used only to check that the reports this tool writes are valid.
