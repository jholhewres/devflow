<!-- Portions adapted from cloudflare/security-audit-skill, Copyright (c) 2025-2026 Cloudflare, Inc., MIT License. See NOTICE. -->

# Protocols, RPC and messaging
Paths: *.proto, *.thrift, *.graphql, *.graphqls, *.gql, *.avsc, *.capnp, *rpc*, *queue*, *webhook*, *consumer*
Words: grpc, protobuf, rpc, thrift, capnp, queue, kafka, nats, amqp, rabbitmq, pubsub, sqs, webhook, websocket, graphql, consumer, producer, subscri

## Framing, schema, and interpretation
Words: protobuf, proto, unmarshal, deserializ, envelope, oneof, varint, canonical

**Message boundary and canonicalization disagreement**
Components disagree on length, compression, duplicate fields, unknown fields, encoding, numeric width, normalization, or envelope/body precedence. Compare generated and custom parsers, gateways, language bindings, and version converters. Confirm which principal, resource, or operation differs after decoding.

**Union, enum, and default confusion**
Unknown variants, missing discriminators, zero values, default privileges, or compatibility mappings reach code that assumes a validated case. Review exhaustive dispatch, default branches, and how old consumers interpret newly added fields.

**Envelope and payload identity mismatch**
Authorization uses trusted-looking routing or envelope metadata while the handler acts on a conflicting tenant, account, subject, object, or sender in the body. Identify which source is authoritative and ensure clients cannot override it.

## RPC identity and authorization
Words: grpc, rpc, interceptor, stream, peer, resolver

**Interceptor and method-path inconsistency**
An authn/authz interceptor applies to unary methods but not streams, reflection, health, gateway-transcoded paths, compatibility services, or individual stream messages. Compare every registration and route to the same operation.

**Peer identity to application-principal confusion**
mTLS, workload identity, bearer metadata, forwarded identity, or broker credentials authenticate a channel, but a caller-controlled field selects the user or tenant. The channel identity and claimed principal must be bound by deterministic policy.

**Per-item and streaming authorization gaps**
A stream, subscription, batch, or bulk message is authorized once, then later items name different resources or continue after role, membership, or token revocation. Re-check where scope can change and bind subscriptions to their original principal.

**Callback and reply-correlation confusion**
Predictable, reused, or cross-tenant correlation IDs let a response, webhook, cancellation, or acknowledgment satisfy another caller's pending operation. Bind each outstanding request to authenticated peer, tenant, operation, and lifecycle.

## Broker and queue isolation
Words: queue, topic, broker, kafka, nats, amqp, rabbitmq, sqs, pubsub, subscri, dead_letter

**Topic, routing-key, and subscription scope gaps**
A publisher or subscriber can select another tenant's topic, wildcard, consumer group, partition, reply queue, or dead-letter route. Check broker-enforced ACLs where visible and application-side namespace construction. Tenant text inside a payload is not isolation.

**Dead-letter, retry, and diagnostic disclosure**
Messages routed to dead-letter queues, error topics, tracing, or operator views contain secrets or cross-tenant payloads accessible to a lower-trust consumer. Review policy and redaction at the failure path, not just normal delivery.

**Untrusted producer treated as control plane**
A message body can declare itself an admin event, provider callback, replication record, or migration instruction without an independently authenticated producer and event type. Verify signatures and source/account/audience binding before privileged handling.

## Replay, ordering, and transaction
Words: idempoten, dedup, replay, ack, nack, redeliver, sequence

**Duplicate delivery and idempotency gaps**
Retries or redelivery repeat a side effect because deduplication is absent, occurs after mutation, or uses a key that collides across tenants or operations. Confirm the broker's delivery model and the side effect that is not naturally idempotent.

**Out-of-order and stale message acceptance**
Older state, revoked membership, canceled work, or pre-step-up authorization arrives after newer state and overwrites it. Review sequence/version checks, tombstones, partition changes, and restore/replay workflows.

**Acknowledgment/commit ordering defects**
Acknowledgment occurs before durable commit and loses security-relevant work, or commit happens before an unreliable acknowledgment and duplicates a mutation. Evaluate transactional outbox/inbox behavior and failure recovery.

**Partial multi-consumer transitions**
Several consumers jointly implement one authorization or business transition, but retries and partial failure leave only a subset committed. Identify invariants that must become durable atomically or compensate with current authorization.

## GraphQL resolver and field authorization
Words: graphql, resolver, dataloader, federation, node

Every GraphQL resolver, including nested fields, node or global-identifier lookups, federation entity resolvers, data-loader batch functions, and mutation return objects. Each must authorize the caller for the concrete object and field; a check only at the root field, or a loader cache without principal in its key, is insufficient.

## Webhook signature over exact received bytes
Words: webhook, signature, hmac, raw_body, verify

Webhook handlers and the body-parsing middleware before them. The signature must be verified over the raw received bytes, including the timestamp, with a key chosen by endpoint or account configuration, before parsing or dispatch. Verification over a parsed, decoded, or re-serialized body is not sufficient.

## Stream resume and replay binding
Words: last_event_id, resume, reconnect, event_source, sse, subscription

Resume inputs of event streams and sockets: last-event identifiers, resume tokens, stored subscription state. On reconnect the server must authenticate again, check current authority, and bind the resume position to the same principal, tenant, and filter. Replayed events need the same per-event authorization as live events.

## Schema and descriptor metadata exposure
Words: introspection, reflection, playground, graphiql, schema

GraphQL introspection, field suggestions in validation errors, interactive consoles, federation service-definition fields, and gRPC reflection registration. Each must be gated by environment and principal on every endpoint and listener. Report only when a protected schema fact or an under-authorized discovered operation follows.

## Authentication-method negotiation and server proof
Words: sasl, mechanism, negotiat, scram, handshake

Authentication-method negotiation in protocol handshakes and login selectors: the server must choose from its own allow-list at the required assurance, never from the peer's offer alone, and must reject anonymous or weaker mechanisms. The client must verify the server's proof before sending credentials or trusting the session.

## Link-layer and pairing state machines
Words: bluetooth, ble, pairing, zigbee, frame

Link-layer and pairing frame handlers: each must check the current state, peer, and integrity protection before a state change; plaintext frames must be refused once protection starts; replay counters must survive reset; the pairing method must meet a configured minimum, and a stored bond must stay bound to its peer.

## Field-protocol function and object authorization
Words: modbus, dnp3, opcua, bacnet, function_code, plc

Function-code and object dispatch in field-protocol servers and gateways: before dispatch, a default-deny policy must authorize the authenticated source for each function, address range, target unit, and operating mode; gateways must preserve caller identity; negotiation down to an unauthenticated mode must be refused.

## Connection state-machine sequence enforcement
Words: connection_state, command, handshake, ftp, smtp, imap

Connection state in protocol daemons: list each message type and the states that accept it. Every command handler must check the authenticated state of its own connection; error, timeout, pipelined, upgrade, and resume paths must reset or revalidate that state and reject any sequence not listed.

## Verified bytes versus consumed object
Words: verify, mac, signature, unmarshal, envelope

Signature or MAC verification on a message, together with the decode that feeds routing and handlers: the verified bytes must be the exact bytes parsed, by one decoder, with no re-serialization, second parse, or unsigned sibling field between verification and use.

## Version negotiation and downgrade fallback
Words: version, negotiat, downgrade, handshake, fallback

Handshake, capability, and version negotiation code and its downgrade-retry branches: offered and selected values must be authenticated by the handshake, both roles must enforce a configured minimum, and a failed negotiation must close the connection instead of retrying in a weaker mode.

## Mail sender, relay, and bounce authority
Words: smtp, mail, relay, bounce, dkim, spf, dmarc

Mail submission, relay, forwarding, and bounce handlers: compare the authenticated submitter with the envelope sender, header sender, and relay destination. Each hop must reject bare line endings and embedded commands, relay only within authenticated scope, and never treat sender-verification results or bounce content as authorization.

## Resolver answer matching and cache admission
Words: dns, resolver, txid, bailiwick, answer

Resolver, stub, and name-cache code: an answer must match an outstanding query by unpredictable identifier, source, and question before it is cached; records outside the queried zone must be dropped; search-suffix expansion and alias chains must not turn an internal name into an externally controlled one.

## Replicated state-machine determinism
Words: consensus, raft, block, vote, validator

Block, transaction, and vote validation in a replicated state machine: every check must complete before any state mutation or vote, with one canonical encoding, the same limits at admission and execution, version-gated fork rules, and no result that depends on map order, floating point, clock, or platform.

## Cross-chain origin, finality, and single consumption
Words: bridge, cross_chain, relayer, finality, chain_id

Cross-chain message handlers: sender identity must come from authenticated bridge context and bind source chain, peer contract, sender, and version; the proof must match a validated root and current signer set at documented finality; the message identifier must be marked consumed atomically before the effect.
