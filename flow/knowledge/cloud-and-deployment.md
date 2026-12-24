<!-- Portions adapted from cloudflare/security-audit-skill, Copyright (c) 2025-2026 Cloudflare, Inc., MIT License. See NOTICE. -->

# Cloud and deployment
Paths: dockerfile, containerfile, docker-compose*, kustomization.y*ml, serverless.y*ml, wrangler.*, *.tf, **/k8s/**, **/kubernetes/**, **/helm/**, **/terraform/**, **/infra/**
Words: iam, assume_role, serviceaccount, service_account, kubectl, helm, terraform, wrangler, cloudflared, presign, signed_url, bucket, ingress, security_context

## Workload identity and IAM
Words: iam, assume_role, serviceaccount, service_account, workload, arn

**Workload identity overreach**
A workload, pod, function, edge worker, or node identity can act on tenants, accounts, resources, or APIs beyond its role, and untrusted request or job input selects that target. Review cloud policy conditions, resource patterns, service-account attachment, namespace mapping, and fallback credentials.

**Cross-account or cross-tenant role confusion**
Role assumption, external IDs, token exchange, workload federation, or resource policies accept identity claims not bound to the intended source account, audience, repository, namespace, or workload. Establish both trust policy and caller-controlled claim.

**Application authorization delegated to cloud metadata**
An app trusts caller-supplied identity headers, tags, labels, account IDs, or resource metadata without verifying they came from the cloud control plane or a trusted proxy. Cloud IAM and application authorization are separate checks.

## Ingress, network, and control-plane
Words: ingress, networkpolicy, egress, proxy, mesh, istio, envoy, loadbalancer

**Unexpected service or management-plane reachability**
An ingress, service, listener, security group, load-balancer annotation, port mapping, or server bind exposes an admin, debug, metrics, node, control-plane, or internal API to a lower-trust network. Missing network controls alone are a finding of `low` confidence; a repository-controlled public route to a sensitive handler can be `confirmed`.

**Trusted-proxy and mesh identity bypass**
A backend accepts forwarded identity, mTLS subject, or authorization metadata from peers outside the intended ingress/sidecar, or an alternate port and health/legacy path bypasses the mesh. Verify header stripping, peer reachability, and fail-open behavior when the proxy is absent.

**Metadata and internal-service reachability**
An untrusted URL, destination, or protocol selection reaches instance/container metadata, control-plane sockets, or internal APIs with workload credentials. Trace URL parsing and redirect handling under the usual injection classes; here establish deployed network, metadata-version, and identity boundaries.

## Container and orchestration
Words: container, docker, pod, securitycontext, privileged, hostpath, capabilit, kubelet, admission

**Host or control-plane capability exposure**
A lower-trust workload can select privileged mode, capabilities, host namespaces, host paths, device mounts, container runtime sockets, or service-account tokens that cross into node/control-plane authority. Bare absence of seccomp or read-only filesystem is hardening unless a reachable operation crosses that boundary.

**Admission and policy path inconsistency**
One deployment route enforces image identity, namespace, resource, secret, or privilege policy while another controller, job, upgrade, restore, or compatibility path does not. Confirm the alternate route and resulting deployed object.

**Namespace and label trust confusion**
Network, admission, secret, or workload-identity policy relies on labels, annotations, names, or namespaces that a less-trusted principal can set. Compare who controls selectors with what authority matching grants.

## Configuration and secret lifecycle
Words: secret, vault, kms, rotat, credential

**Security-control precedence drift**
Development values, chart defaults, environment variables, command-line flags, feature gates, sidecar injection, or per-region overlays disable authentication, transport security, tenant scoping, or audit policy in a deployed environment. Render the final configuration for each maintained deployment, not just the base file.

**Secret exposure across workload boundaries**
Secrets enter logs, crash reports, process arguments, shared environment, broad volumes, build outputs, service discovery, or read APIs accessible to another workload or tenant. Check secret type and authority; a public endpoint or key ID is not a credential.

**Credential renewal and outage fallback**
Failure to mount, refresh, rotate, or revoke a workload credential causes stale credentials to remain active or an app to accept a less trusted identity mode. Review startup, readiness, reconnect, and cached-client behavior.

## Managed storage, events, and edge
Words: bucket, s3, r2, presign, signed_url, blob, storage, wrangler, tenant, transform

**Object and signed-URL policy confusion**
Bucket/container policy, object keys, CDN origins, or signed URLs fail to bind principal, operation, object namespace, audience, or expiry. Review list/version operations and write paths as well as reads.

**Event-source identity confusion**
A function or worker trusts event body fields as source identity without validating provider-signed envelope, subscription/topic, account, region, and replay state. Compare push, pull, retry, and dead-letter paths.

**Edge/runtime boundary mismatch**
An edge or serverless runtime assumes a secret, API, filesystem, isolation, or tenant policy that differs from the origin runtime, and fallback to origin changes authority or cache behavior. Confirm which configuration selects each path. For each feature that lets a tenant change shared behaviour (rules, transforms, scripts, cache or routing options, origin choice, outbound requests), does the effect stay inside that tenant's scope? A request that tenant code makes must be checked against the tenant that made it, not the owner of the target, and every policy stage must apply to it. Which proxy features parse and act on response content (includes, rewriting, script injection, transforms)? Can origin or user content insert a directive that the proxy runs?

## Serverless, edge, and stateful-object
Words: worker, isolate, binding, stub, entrypoint, preview, durable, exclude, actor, alarm, websocket, rpc, props

**Shared state in a reused isolate or warm instance**
One isolate or warm instance serves many requests and users. A module-level variable, memoized client, or in-memory cache that holds request, user, or tenant data leaks to the next request. Check each top-level mutable value that request code writes.

**Edge-set request metadata on another entry path**
The edge sets client address, country, and identity headers only for traffic that enters through it. A default platform hostname, a preview URL, an internal binding, a stateful-object stub, or a subrequest reaches the same code with headers that the caller sets. Check what the code trusts on each entry path.

**Function layer skipped by routing or asset rules**
A route manifest, an exclude list, an assets-first setting, or a fail-open mode serves some paths without the function or middleware that authenticates. Compare these paths with the paths that the authentication must cover.

**Serverless binding authority**
Look at function and worker configuration for each environment, and at code that picks a binding or stateful-object name from request input. Each function must hold only the bindings it uses, preview environments must not bind production resources, and binding or object names must come from a server-side tenant map.

**Service-binding callee trust**
Look at handlers that other functions reach through a service binding. The callee must authorize the end principal and tenant on each call and must not treat arrival over a binding as authority. A missing binding must fail closed, with no ambient-credential fallback.

**Objects addressed by name**
When a request names a long-lived object (actor, room, session, document, workspace), is the name bound to the caller by authorization before use? Can a connected client write state that later selects a resource or sets a permission?

## Name and route ownership
Words: hostname, domain, subdomain, dns, cname, prefix, register, custom_domain, advertis

**Registration, advertisement, and mapping origin**
Handlers that accept service registrations, route or address advertisements, lease options, and port-mapping requests: the sender must be authenticated and limited to names, prefixes, and ports it owns; conflicting or stale records need a defined winner and expiry; consumers must authenticate the endpoint they reach. When an operation attaches a name to a resource (hostname, subdomain, route, path prefix, address range, package or bucket name), does it check the caller's authority over the parent namespace and over any current claim? What happens to traffic and grants for the name when the resource is deleted, disabled, or recreated by someone else?

**Dangling DNS reference and zone configuration**
Look at every DNS record, delegation, and name-server setting declared in the repository. Alias and delegation targets must be resources the owner still declares, and teardown must delete the record before the resource. Zone transfer must be restricted to named secondaries. Unknown provider claimability is a finding of `low` confidence.

## Orchestrator RBAC rule and binding scope
Words: rbac, cluster_role, role_binding, verbs, impersonate

Look at every role, cluster role, and binding. Rules must name resources and namespaces without wildcards; bind, escalate, impersonate, token-create, secret-read, and workload-create verbs must not reach a lower-trust subject; a binding must not name subjects from another namespace or a broad group.

## Admission registration scope and failure policy
Words: admission, validating_webhook, mutating_webhook, failure_policy, kyverno, gatekeeper

Look at each admission webhook or policy registration: operations, resources, subresources, API versions, namespace selectors, failure policy. The policy must cover create and update, ephemeral and debug containers, every served version, and controller-created children, and must reject when the webhook is unreachable.

## Tenant context across control-plane hops
Words: tenant, operator, controller, reconcil, queue

Look at each hop of a control-plane operation: API, queue, operator or controller, provider call. The tenant or account must come from the authenticated context, travel unchanged, and be checked against the final resource. A shared operator must not resolve a tenant-authored cross-tenant reference with its own identity.

## Service-account selection and token audience
Words: service_account, serviceaccount, audience, token_request, token_review, projected

Look at every place a workload spec, job template, or controller chooses a service account, and at every token request and token review. A lower-trust author must not select a more privileged service account. Tokens must be short-lived and audience-bound, and the receiver must check the audience.

## Secret reference resolution by an injector
Words: vault, injector, annotation, secret_ref, external_secret, secret_store

Look at injectors, operators, and binding APIs that resolve a secret name, path, or version from a template, annotation, or request. The resolver must check that the requesting workload or tenant may read that exact secret, and must not fetch it under its own broader identity.

## Key service boundary and key versions
Words: kms, key_version, keyring, encryption_context, hsm

Key-service policies, key-version fields, and key caches: policy must name specific principals and operations, forbid export, and require an encryption context; new encryption must use only the active version; rotation and revocation must invalidate caches; deployed configuration must have no local-key or emulator fallback.

## Origin reachable around the edge
Words: origin, cdn, firewall, security_group, edge

Look at each origin listener behind a CDN, filter, or gateway. Network rules, an authenticated pull, or private networking must admit only the edge, or the origin must repeat the edge's authentication, filtering, rate limits, and logging. The default virtual host must deny unknown names.

## Visibility and sharing settings as code
Words: visibility, acl, public_read, share_link, listing

Look at visibility and sharing settings declared as code for registries, repositories, CI artifacts and logs, organizations, and tenants. Defaults must be private; public links, guest grants, and application grants must be explicit and expiring. Web roots must not serve backups, dumps, version-control directories, or directory listings.

## Listener transport profile
Words: listener, tls, ssl_policy, min_protocol, hsts

Look at the TLS block of every listener and ingress, including alternate ports and both address families. Each must set a minimum protocol version and cipher policy, redirect plaintext, send strict-transport headers where suitable, and require client certificates wherever a sibling listener does.

## Declared state not enforced
Words: ignore_changes, lifecycle, prune, drift, reconcil

Look at infrastructure code for directives that ignore out-of-band changes to security attributes, disabled reconciliation or pruning, and resources referenced but not managed. Security attributes must stay under reconciliation, and each exception must name an owner and an expiry.

## Edge stage order and origin cache-directive override
Words: edge, waf, cache_control, no_store, cache_rule

Order of edge stages (cache lookup, WAF, authentication, edge function) and edge rules that override origin cache directives, in every region and failover origin. A cached response must be served only after the access checks; origin `private` or `no-store` must survive edge rules; the origin must authenticate the edge.

## Remote-shell host and principal scope
Words: ssh, known_hosts, authorized_keys, hostkey, principal

Remote-shell client calls, daemon configuration, authorized-key files, and certificate-principal maps: host keys must be checked against pinned known keys and never auto-accepted; each key or principal must map to named accounts with source, forced-command, subsystem, and forwarding limits that also hold through jump hosts.

## Tunnel peer selectors and pushed routes
Words: tunnel, wireguard, ipsec, allowed_ips, peer

Tunnel peer configuration and the gateway or client code that installs selectors, allowed address ranges, routes, and pushed resolver settings: each peer's ranges must be disjoint and bound to its authenticated key, pushed routes filtered by local policy, and rekey or failover must reinstall the same policy.

## Sandbox launcher fail-closed attachment
Words: seccomp, cgroup, apparmor, selinux, unshare, launcher

Launcher code that starts untrusted code, on every launch, restart, restore, and compatibility path: namespace, cgroup, syscall-filter, and mandatory-access setup must each succeed and be verified before exec. Any setup error must abort the launch; no path may continue unconfined or attach policy after exec.

## Effective sandbox capability set
Words: capabilit, sandbox, manifest, grant, runner

The code that computes a run's effective capabilities from manifests, flags, overlays, compatibility modes, and fallback runners: the result must be deny-by-default, never broader than the declared grant, fixed to the run identity at launch, and reduced in the running worker when the grant is downgraded.

## Sandbox network egress
Words: egress, netns, sandbox, proxy, firewall

The network setup of a sandboxed run and every host-side fetch or socket import: the run must have its own network namespace, a cleared proxy environment, and default-deny egress applied to each resolved address of both IP families, checked again after every redirect.

## Egress enforcement on every runtime
Words: egress, no_proxy, http_proxy, outbound, allowlist

Proxy settings, proxy-exception lists, and egress rules for each runtime that makes outbound requests: exception matching must use the canonical host and cover IPv6 and ports, proxy failure must not fall back to a direct connection, and queue, serverless, and regional workers must carry the same deny-by-default egress policy.
