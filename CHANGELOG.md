# Changelog

## Unreleased

- Add an experimental HTTP GET client with connection pooling, response limits, deadlines and opt-in redirects.

- Parse borrowed Matrix identifiers and serialize them as JSON strings.
- Decode event envelopes, room messages and structured server errors.
- Exercise UserId with Zig fuzzing and decode a real Synapse error in integration tests.

- Expose the package version through the Zig module `matrix`.
- Add an isolated Synapse and PostgreSQL test environment.
