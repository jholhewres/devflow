<!-- Portions adapted from cloudflare/security-audit-skill, Copyright (c) 2025-2026 Cloudflare, Inc., MIT License. See NOTICE. -->

# Resource exhaustion
Paths: *limit*, *quota*, *throttl*, *parser*, *regex*
Words: regex, reg_exp, recurs, decompress, gunzip, zlib, backoff, retries, throttl, quota, concurrency, max_size, max_len, max_depth, max_bytes, max_count

## Computational amplification
Words: regex, regexp, recurs, decompress, gunzip, inflate, zlib, depth, nested, complexity

**Superlinear parsing, matching, or evaluation**
Small accepted input drives catastrophic regex backtracking, nested parsing, recursive validation, symbolic evaluation, graph traversal, template expansion, or adversarial sort/hash behavior. Derive accepted depth/cardinality and complexity, then demonstrate a bounded growth curve locally.

**Decompression and representation amplification**
Compressed, sparse, nested, aliased, or encoded input expands far beyond the checked transfer or file size. Verify limits after every expansion and across parser stages, including archives, images, fonts, structured documents, and protocol compression tables.

**Database and downstream query amplification**
A small request creates broad scans, pathological joins, fan-out, unbounded sort/aggregation, or many downstream calls because query depth, filter cardinality, pagination, or expansion fields are not bounded. Confirm authorization does not intentionally permit the same resource scope.

## Resource accumulation
Words: buffer, readall, unbounded, cardinality, tempfile, mktemp, goroutine, cancel

**Unbounded buffering and cardinality**
Bodies, out-of-order streams, uploads, sessions, unique cache keys, metrics labels, log fields, subscriptions, or pending jobs accumulate without per-item and aggregate limits. Find cleanup and expiration on disconnect, timeout, cancellation, and partial parse.

**File descriptor, handle, and temporary-resource leaks**
Malformed or canceled work misses cleanup and retains sockets, files, database cursors, timers, subprocesses, temporary files, or object references. Confirm the leak repeats through bounded local iterations and affects a shared pool.

**Detached work after cancellation**
Client timeout, disconnect, canceled job, or failed authorization returns control but leaves database, model, network, or worker work running. Trace cancellation and deadline propagation through every layer.

## Quota and scheduling
Words: quota, ratelimit, rate_limit, throttl, limiter, pool, semaphore, priority, concurrency, frame, hpack, qpack, dnssec

**Pre-authentication work imbalance**
Expensive parsing, key lookup, cryptography, decompression, or external requests happen before authentication and the earliest size/rate gate. Compare minimal requester effort to shared service cost and check upstream limits. For each protocol frame or record that costs the receiver work and the sender little (stream open and reset, header continuation, table updates, signatures or keys to try), is the work for each connection or query bounded? Does the bound hold when the peer never completes the request?

**Quota-accounting scope and reset gaps**
Accounting uses attacker-influenceable IP, route, tenant, key prefix, task ID, or other dimension, allowing one principal's work to escape its intended budget or consume another principal's allocation. Review integer overflow, distributed races, retries, reconnects, and account switching.

**Worker, pool, and priority starvation**
Low-priority or attacker-controlled jobs hold shared locks, workers, database pools, event-loop turns, or scheduler priority needed by unrelated users. Require a path that bypasses queue/concurrency fairness or retains a slot beyond its deadline.

## Failure and recovery
Words: retry, retries, backoff, panic, deadlock, fallback, circuit, poison, crash

**Reachable fatal error or deadlock**
An untrusted input reaches `panic`, abort, fatal assertion, unhandled exception, process exit, lock cycle, or infinite loop in a shared process. Confirm supervisor scope and whether one worker or the whole service becomes unavailable. A restarted isolated worker may reduce impact but does not erase the defect.

**Retry storm and fail-open amplification**
Timeouts, dependency errors, partially processed messages, or health-check failures trigger synchronized or unbounded retries without jitter, ceilings, circuit breaking, or deduplication. Verify one bounded failure source can create persistent aggregate work.

**Poison-record and head-of-line blocking**
One malformed record or message repeatedly fails at the front of a shared queue, partition, startup scan, migration, or recovery loop. Review skip/quarantine policy, offsets, and whether other tenants share the blocked unit.

**Unsafe recovery and capacity rollback**
A restart, restore, fallback, or cleanup path rebuilds unbounded state, ignores current quotas, or restores the input that immediately repeats failure. Recovery correctness is part of availability.

## Inference work bounds
Words: inference, embedding, tokeniz, max_tokens, batch, gpu

Look at each inference, embedding, and tokenization entry point. Limits must bound token count, output length, batch size, history length, and concurrent accelerator use for each principal and globally. A request must not load an arbitrary model, and cancellation must release workers and accelerator memory.

## GraphQL expanded-execution cost budget
Words: graphql, complexity, depth, alias, fragment

GraphQL depth, complexity, and rate limits. The budget must count expanded execution: aliases, fragment spreads, directives, variable-driven list sizes, multiple operations, and HTTP batch arrays, and must be enforced before resolvers run. A depth limit alone, or a limit counted per HTTP request, does not bound work.

## Metering and funded-resource reservation
Words: meter, usage, credit, trial, quota, billing

Metered and funded operations (usage counters, trials, credits, created resources): the reservation must be atomic and keyed on the canonical billing principal, unit, and period; each committed effect must emit one idempotent usage record; adjustments must be sign-checked; every failure and cancellation path must release.

## Cost and spend amplification (new class under Quota and scheduling)
Words: billing, spend, cost, metered, egress, budget

Each call to a metered service (model, messaging, rendering, serverless, egress, storage): the paying principal must be stable and authorized, and a hard per-principal and aggregate cap on units, output size, and spend must apply before the call and cover retries, child work, and detached work.

## Network and response amplification (new class under Computational amplification)
Words: udp, amplif, reflect, broadcast, multicast, recipients

Connectionless or unauthenticated responders: the response must not exceed the request in size until the source address is validated. Request-chosen recipient lists, subscriptions, and notification chains: recipient authorization, a fan-out cap, deduplication, loop detection, and a per-principal egress quota must be present.

## Graceful-degradation bypass (new class under Quota and scheduling)
Words: shed, brownout, admission, overload, degrad

Load-shedding, brownout, and admission code: the decision must run at the final shared sink on a canonical workload identity. Alternate routes, content negotiation, cache-defeating parameters, and fail-open states must not reach the full-cost path, and priority or tier must come from the authenticated entitlement, not a request field.

## Crash-loop and restart amplification (new class under Failure and recovery)
Words: restart, liveness, readiness, probe, supervisor

Supervisor configuration, orchestrator restart policy, and liveness or readiness probes: restarts must have backoff and a budget, a durable trigger (persisted job, configuration, replayed record) must be quarantined after a bounded number of failures, and probes must tolerate bounded warmup instead of restarting the worker.

## Layered retries and fallback limits (extend Retry storm and fail-open amplification)
Words: retry, retries, backoff, fallback, attempts

Every layer on one call path that retries (client library, handler, queue, workflow, supervisor): one owner or a total attempt-and-time budget must bound the product of the layers. A fallback taken when a dependency fails must keep the limits of the primary path.

## Livelock, missed wakeup, and lease cycles (extend Reachable fatal error or deadlock)
Words: lease, mutex, condvar, deadlock, wakeup

Lock, lease, transaction, and condition-variable code reachable from requests: acquisition must follow a global order or have a deadline, conflicting retries must back off so they cannot livelock, waits must re-check their predicate after wakeup, and distributed leases must expire with a recovery path.

## Run teardown completeness
Words: teardown, kill, cgroup, process_group, cancel, cleanup

Each exit path of a sandboxed run (normal, timeout, cancel, disconnect, crash, failed start): it must kill the whole process group or cgroup and wait for it, close descriptors, revoke run credentials, and delete scratch before the worker is reported free or reused.

## Guest execution metering
Words: fuel, wasm, guest, sandbox, deadline

The limits set for submitted code: fuel or deadline, memory, table, stack, processes, descriptors, disk, and output. Every compilation tier and host call must be charged, limits must not reset on re-entry or retry, and a kernel-enforced per-run limit must back the engine's own accounting.

## Metered-execution budget and revert blocking
Words: gas, revert, payout, payable

Loops, batch executors, and payout paths that run under a per-transaction execution budget: iteration over caller-grown collections must be bounded or paginated, a reverting recipient or item must not block the others (pull-based withdrawal or failure isolation), and sponsored fees must be metered per principal.
