---
name: sarif-output
description: Write terminal traces and SARIF 2.1.0 reports
---

- Top level: `$schema`, `version: "2.1.0"`, `runs[]`.
- `tool.driver`: name, version, `rules[]` (id, shortDescription, properties.tags with the CWE,
  properties."security-severity" as a string).
- `results[]`: ruleId, level (error, warning, note), message.text, locations, codeFlows,
  partialFingerprints.
- Location: physicalLocation.artifactLocation.uri (relative, forward slashes) and
  region with 1-based startLine and startColumn.
- codeFlows[].threadFlows[].locations[].location: source first, sink last.
- Fingerprint from rule id, file, function name and normalized sink code, not line numbers.
- Sort findings so output is identical between runs despite rayon.
- Suppressed findings are not reported.
