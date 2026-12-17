## Features

- Refactored to use Montoya API
- Require Java 21 (matches current Burp Suite's recommended runtime).

## Fixes

- Fix `createTokensFromJson` infinite recursion when extracting tokens from nested/array JSON responses (was stack overflow).
- Fix HTML export emitting a malformed closing `<th>` tag for the last column header.
