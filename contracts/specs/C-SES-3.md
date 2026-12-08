# C-SES-3: Session limits

Plan section 2.2. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **partial**.

## Contract

Body: 8 MiB on the wire, by Content-Length or by bytes received (413 `too_large`; a Content-Length that is
not an integer is 400 `bad_content_length`). A body starting with the gzip magic is decompressed: over
5 MiB after gunzip is 413 `too_large`, a truncated or corrupt gzip is 400 `bad_gzip`. A body that is not
gzip and is over 5 MiB is also 413 `too_large`.

Segment: at most 50,000 lines (413 `too_many_lines`) and 200,000 strings, keys and values together (413
`too_many_values`); the CPU work of one step has a 2 s budget (`SESSION_SEGMENT_BUDGET_S`; over: 413
`too_expensive`). A record nested deeper than 64 levels does not fail the segment with 413: that line is a
bad line of kind `too-deep`, and the ingest answers 422 with `lines` and `kinds` (C-SES-6).

Admission for the CPU-bound steps: 2 run at once, at most 4 wait (one more: 503 `busy` with
`reason: "queue_full"`), a wait longer than 10 s is 503 `busy` `reason: "wait_timeout"`, and one caller
identity may have only one step running or waiting (503 `busy` `reason: "caller_concurrency"`). An ingest
takes this slot three times in a row (scan, source validation, parse); a blob takes it once.

## Python reference

- `memory-mcp/sessions_app.py:73-74`
- `memory-mcp/sessions_app.py:573-615`
- `memory-mcp/sessions_app.py:662-681,703-733,747-792`
- `memory-mcp/sessions_app.py:795-892`

## Test

case `limits`: wire, gunzip, small gzip, 50,001 lines.

## Notes

Not exercised yet: the ±1 boundaries, depth 64 and the 4-waiter queue.
