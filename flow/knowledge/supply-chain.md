<!-- Portions adapted from cloudflare/security-audit-skill, Copyright (c) 2025-2026 Cloudflare, Inc., MIT License. See NOTICE. -->

# Supply chain and release
Paths: **/.github/workflows/*, .gitlab-ci*, **/.circleci/*, jenkinsfile, package.json, go.mod, cargo.toml, pyproject.toml, gemfile, pom.xml, build.gradle*, .npmrc, .goreleaser.*
Words: pull_request_target, github_token, postinstall, preinstall, cosign, sigstore, goreleaser

## Dependency and build-input
Words: dependencies, devdependencies, lockfile, registry, npmrc, install

**Dependency source and namespace confusion**
Resolver configuration can select an unintended public/private namespace, fallback registry, mirror, repository, or source URL. Review package names, source priority, lockfile and checksum use, alternate build files, platform-specific resolution, and first-install versus update behavior.

**Mutable and unbound build inputs**
Builds consume branches, tags, unverified submodules, downloaded tools, generated assets, remote includes, floating CI actions, or container tags whose content can change without source review. Require a lower-trust writer and a path into trusted build output; reproducibility by itself does not prove authenticity.

**Generated-source and codegen provenance gaps**
Schemas, vendored archives, generated clients, localization, documentation examples, or binary blobs produce executable or shipped content without the same review and integrity gate as source. Compare local regeneration with committed output and verify who controls input and generator.

**Build-context inclusion**
Secrets, local configuration, repository metadata, test fixtures, or developer artifacts enter a package or image because the build context and ignore rules exceed intended release inputs. Confirm that the resulting artifact exposes a real credential, private data, or privileged configuration.

## CI and automation
Words: workflow, pull_request_target, github_token, runs_on, artifact

**Untrusted code in a privileged workflow**
A pull request, issue comment, fork, dependency update, or external event runs contributor-controlled code with protected secrets, write tokens, deployment authority, or a trusted runner. Compare trigger type, checkout ref, approval gate, environment protection, and permission narrowing. Do not assume repository-host defaults that are not in source.

**Workflow command and expression confusion**
Attacker-controlled branch names, commit messages, issue fields, artifact names, matrix values, or generated output enter shell commands, template expressions, paths, or privileged workflow inputs without canonical validation.

**Cache, artifact, and workspace trust mixing**
A lower-trust job can populate a cache, artifact, shared workspace, or output that a higher-trust job later restores and executes or releases. Review cache keys and namespaces, artifact producer identity, digest binding, retention, and whether promotion re-resolves by mutable name.

**Automation identity overreach**
CI jobs receive permissions beyond the operation, repository, environment, or duration needed, and untrusted job inputs can select the affected resource. Missing least privilege alone is hardening; require a reachable privileged action.

## Release and update
Words: release, publish, cosign, sigstore, provenance

**Build-to-promotion substitution**
Tests, review, signature, and publication refer to mutable tags, filenames, channels, or artifact IDs rather than the same immutable digest. Check every copy, repack, architecture merge, and provenance step between build and release.

**Release authorization and signing-policy gaps**
A release or signature is accepted from the wrong workflow, repository, branch, environment, key role, or threshold. Review identity claims inside attestations and verify the consumer validates them, not just a valid signature. Rotation, expiry, and revocation must fail closed where policy requires.

**Update metadata and rollback confusion**
An updater authenticates payload bytes but not version, product, platform, channel, target path, expiry, or rollback state, or it accepts metadata and payload from different authorized transactions. Verify atomic installation and recovery behavior. A signature API call without policy binding is incomplete.

**Plugin and extension trust expansion**
An extension package gains host authority beyond its declared scope, a lower-trust publisher can replace another publisher's identity, or install/update hooks run before authenticity and capability checks. Intended installation of arbitrary same-user plugins is not a privilege boundary.

## Pipeline-to-cloud federation claim binding
Words: oidc, id_token, federat, audience, workload_identity

Look at the cloud trust policy that accepts pipeline identity tokens, beside the workflows that request them. Conditions must match exact issuer, audience, repository, ref or protected environment, and calling workflow. No wildcard subject may admit pull-request, fork, unprotected-branch, or foreign reusable-workflow jobs.

## Released name still trusted
Words: bucket, scope, organization, domain, rename

Look at storage names, repository and organization paths, package scopes, tenant names, and redirect or webhook hosts that source, clients, and install scripts reference. Each must be owned now and pinned by digest or ownership token; references must be removed before the name is renamed or released.

## Source maps and build metadata in public bundles
Words: sourcemap, source_map, devtool, bundle, webpack

Look at production build configuration and the published asset list. Source maps, embedded source content, absolute paths, internal hostnames, and environment values must be stripped from public bundles or uploaded to a private store, and the static host must deny map files.

## Firmware update verification scope and order
Words: firmware, update, ota, manifest, delta

Firmware updater and recovery installer code: one authenticated manifest must bind every nested component, delta base, target model, and security version; verification must complete before any extraction, flash write, or activation; USB, serial, and recovery channels must run the same check and fail closed.

## Runner command and environment files
Words: github_env, github_output, github_path, add_mask, runner

Workflow steps that write to runner environment, output, or path files, or print runner commands: values from event fields, artifacts, or lower-trust jobs must be free of line breaks and delimiters, or written with a random delimiter. Privileged and reusable workflows must apply the same check to inherited values.

## Plugin grant lifetime
Words: plugin, grant, permission, reload, disable

Plugin disable, reload, update, and permission-change handlers: callbacks, handles, and host objects issued under the old grant must be invalidated, and each host API call must check the plugin's current grant at the sink, with no wildcard match beyond the declared permissions.

## Workflow environment and output file injection
Words: github_env, github_output, github_state, workflow, step

Look at every workflow step that writes to the environment, output, search-path, or state files of the job. A value from an event field, artifact, or lower-trust job must be validated as a single line under a fixed name, so it cannot define other variables or outputs for later steps.

## Lockfile enforcement at install
Words: lockfile, frozen, npm, pip, install

Look at each dependency install command in CI, container, and release builds, and at every lockfile in the tree. The install must run in frozen mode against the one lock for that build target and fail when manifest and lock differ; no build step may regenerate or bypass the lock.

## Attestation and provenance subject binding
Words: attestation, provenance, slsa, sbom, digest

Look at each gate that reads an attestation, provenance statement, or component inventory. It must verify the signature, match the subject digest to the exact artifact in hand, check predicate type, builder, source, and required materials, and reject a missing, expired, or replayed statement.

## Secrets retained in layers and packaged debug output
Words: dockerfile, arg, layer, secret, debug

Look at image build files and packaging steps for secrets passed as build arguments, files copied and deleted in a later layer, whole-stage copies, and shipped source maps or debug bundles. Secrets must arrive through build-time mounts, and the artifact must be assembled from an explicit include list.

## Version and alias comparison rules
Words: semver, version, advisory, purl, compare

Look at code that compares versions, evaluates ranges, or joins advisory and package identifiers for an allow, deny, or update decision. It must apply the comparison rules and canonical name form of the package's own ecosystem, including prerelease, epoch, revision, and local-version forms, and keep distinct aliases distinct.

## Look-alike package names and install hooks
Words: postinstall, preinstall, install, package, dependency

Look at each added or renamed dependency, extension, and build plugin. Its name and publisher must match the intended project exactly, not a near-miss spelling, separator change, or unscoped copy of a scoped name, and installs on credentialed workers must not run lifecycle hooks of unreviewed packages.

## Release contents that differ from reviewed source
Words: tarball, fixture, base64, b64, blob, obfuscat, sdist, maintainer

Look at release archives beside the tagged tree, and at build, install, and test scripts. Each released file must match the tagged source or a reproducible build of it, and no build or install step may run content that it extracts or decodes from a test fixture, binary blob, or encoded string, or a script that it fetches without a pinned digest; a new hook, obfuscated code, or publishing change that the reviewed source does not explain is a finding.

## Affected components outside the lockfile
Words: vendor, bundled, third_party, base_image

Look beyond lockfiles at vendored trees, bundled or copied libraries, base-image packages, and plugins for components with published advisories. For each, the resolved version, with vendor backports counted, must be outside the affected range, or the affected function must be unreachable from untrusted input in the shipped artifact.

## Plugin update, downgrade, and removal lifecycle
Words: plugin, update, downgrade, uninstall, capabilit

Look at plugin update, downgrade, disable, and uninstall paths. An update that declares new capabilities must require a new grant, an older or revoked version must be refused, and removal must delete the plugin's grants, registered hooks, and stored credentials.
