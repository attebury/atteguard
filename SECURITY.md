# Security Policy

Atteguard provides shared trust-decision primitives — path containment,
secret/path-pattern scanning, argv allowlisting, authority-claim conformance
checking, signature verification, and diagnostic-event validation — for
consuming repositories in the forest ecosystem. It does not itself grant
merge, release, or workflow authority, and it cannot guarantee that a
consuming repository correctly *wires* a given primitive into every place a
trust decision is made: a consuming repo's correct use of an atteguard
primitive remains that repo's own responsibility.

Each module ships adversarial tests (named `*.self-issued.test.js`) that
reproduce the specific exploit it was extracted to close. Passing tests are
evidence a module resists the exploit its test suite encodes; they are not
proof of an arbitrary call graph, runtime write-success evidence, or a
guarantee against vulnerabilities not yet identified.

Report security concerns privately to the project maintainer before public
disclosure. Do not include tokens, private forge payloads, or local
credential files in reports.
