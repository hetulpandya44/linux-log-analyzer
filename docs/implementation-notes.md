# Implementation Notes

- The parser now reads files line by line, which is easier on memory and still simple enough to understand.
- `auth.log`, `syslog`, and `auto` modes are supported through the same parsing flow.
- Keyword filtering is just a straightforward substring match so it stays easy to explain and modify.
- The brute-force detector now uses the strongest sliding window for each IP instead of stopping at the first 5-attempt window.
- Real-time monitoring is handled by a small polling thread so the project does not depend on `watchdog`.
