## Critical rules the agent must follow before doing anything
- Read `README.md` before acting.
- Update `CHANGELOG.md` for user-facing changes. Categorize using `## Features` and `## Fixes`.

## Testing and contribution
- Always write unit tests and check that they pass for new and changed business logic.
- Changed and new code should have at least 80% code and branch coverage per file.
- Always run unit tests to verify changes.
- Test both positive and negative scenarios.
- Do not rename files without a valid technical reason.
- Always run the Maven Spotless task (`mvn spotless:check`, or `mvn spotless:apply` when fixing) after changes are made to ensure good coding standards.
- Always ensure the Maven build task is run after final changes (`mvn -B clean verify`).
- 
## Explicit prohibitions what agents must NOT do
- Do not bump major versions of core dependencies without approval.
- Do not rename files without a valid technical reason.

## Documentation
- Keep documentation up-to-date and accurate.
- Use clear language.
- Follow a consistent style and format for documentation.
- Use examples and diagrams to illustrate concepts.
- Environment variables used for configuration must be documented in a table along-side similar variables.

## Java best practices
- Prefer immutability: use `final` for fields/variables where possible; avoid mutable static state.
- Use meaningful names and small methods; keep classes focused on a single responsibility.
- Null-safety: fail fast with `Objects.requireNonNull` or use `Optional` for truly optional returns; validate public method inputs.
- Concurrency:
  - Avoid shared mutable state; use thread-safe collections and `ConcurrentHashMap` when needed.
  - Guard background threads/services with proper lifecycle management and interruption handling.
- Exceptions:
  - Use checked exceptions for recoverable conditions and unchecked for programmer errors.
  - Do not swallow exceptions; add context and rethrow or handle. Avoid logging and rethrowing without need (double logging).
- Logging:
  - Use a consistent logging facade (e.g., SLF4J) and appropriate levels (`trace`/`debug`/`info`/`warn`/`error`).
  - Never log secrets, API keys, tokens, or PII; redact sensitive data.
- I/O and resources: use try-with-resources; close streams/sockets; set timeouts for network calls.
- Collections: prefer interfaces (`List`, `Map`) in APIs; avoid returning internal mutable collections (return unmodifiable views or copies).
- Equality and hashing: when overriding `equals`, always override `hashCode`; keep them consistent and immutable.
- Testing: write unit tests for business logic; include positive and negative cases; avoid time/date flakiness (use fixed clocks).
- Performance: measure before optimizing; avoid premature micro-optimizations; consider algorithmic complexity.
- Security: validate and sanitize external inputs; use safe defaults; avoid reflection unsafe operations; keep dependencies updated.


## Burp Suite Extensions — best practices
- API usage and lifecycle
  - Implement `burp.api.montoya.BurpExtension` once; set the name via `api.extension().setName(...)`.
  - Obtain the `MontoyaApi` instance in the `initialize(MontoyaApi api)` method — it is the single entry point for every extension API. Inject it into your own classes rather than reaching for a static reference wherever possible.
  - Register only the listeners and UI you need (`IHttpHandler`, proxy `ProxyRequestHandler`, `userInterface().registerSuiteTab(...)`, menus via `menuBar().registerMenu(...)`, context menu/Item providers, etc.).
  - Prefer `api.http().sendRequest(...)` and `api.http().registerHttpHandler(...)` over manual socket/HTTP plumbing; use the Montoya model classes (`HttpRequest`, `HttpResponse`, `HttpRequestResponse`) rather than parsing raw bytes.
  - Handle unloads: register an unloading handler via `api.extension().registerUnloadingHandler(...)` and release resources in it (stop executors, deregister listeners via the returned `Registration` objects, flush buffers). Do not keep background threads running after unload.

- Threading, UI, and performance
  - Do not block Burp UI/listener threads; offload heavy or IO work to bounded executors with backpressure and timeouts.
  - Update Swing UI only on the EDT using `SwingUtilities.invokeLater` (or `invokeAndWait` when required).
  - Keep hot-path code allocation-light; avoid copying large request/response bodies unnecessarily. Use streams/byte arrays and process incrementally where possible.
  - Batch outbound network calls to avoid degrading Burp performance.

- Memory and data handling
  - Treat HTTP messages as bytes-first; do not assume UTF-8 unless `Content-Type` indicates a charset. Use the Montoya model/body APIs to decode headers and bodies.
  - Avoid retaining `HttpRequestResponse` objects and raw bodies long-term; store only derived, minimal data (IDs, offsets, hashes) when feasible.
  - Never mutate shared arrays returned by APIs without copying; prefer defensive copies for data you persist.

- Configuration, settings, and UX
  - Persist user settings via `api.persistence().extensionData()` / `api.persistence().preferences()`; validate inputs and provide sensible defaults.
  - Do not store secrets in plaintext; never log tokens, credentials, or PII. Redact sensitive headers/fields in logs and UI.
  - Expose a concise suite tab (a Swing `Component` registered via `registerSuiteTab(...)`) for configuration/status with clear enable/disable controls and a debug logging toggle.
  - Provide clear error messages and recovery hints in the UI and Extender output.

- Robustness and error handling
  - Fail safe: on network errors or downstream outages, back off (with jitter), queue within bounds, and drop oldest items rather than freezing the UI.
  - Catch and log exceptions in background tasks with enough context (use `api.logging()`); prefer structured messages. Do not double-log and avoid stack traces at `info` level.
  - Validate and sanitize any external inputs used to build HTTP requests or file paths.

- Compatibility and boundaries
  - Use only public `burp.api.montoya.*` APIs; avoid reflection and reliance on undocumented/internal classes. Do not mix the legacy `burp-extender-api` with Montoya — this project is Montoya-only.
  - Test on recent Burp Suite Community and Professional editions; avoid version-specific assumptions.
  - Keep Java compatibility aligned with Burp's supported runtime (JDK 21); avoid conflicting dependency versions and shade/relocate if necessary to prevent classpath clashes.

- Testing and observability
  - Unit test parsing and transformation logic with Montoya model objects (positive and negative cases) using a stub `MontoyaApi`/factory rather than the live Burp environment.
  - Add integration tests around message handling using recorded fixtures where feasible; avoid network flakiness with mocks or local test servers.
  - Include lightweight metrics/counters (e.g., handled count, last error time) surfaced in the UI for troubleshooting.
