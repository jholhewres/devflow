<!-- Portions adapted from cloudflare/security-audit-skill, Copyright (c) 2025-2026 Cloudflare, Inc., MIT License. See NOTICE. -->

# Desktop, mobile and local IPC
Paths: androidmanifest.xml, info.plist, *.swift, *.kt, *.m, *.mm, *electron*, *preload*, *ipc*
Words: deeplink, deep_link, universal_link, webview, web_view, wkwebview, wk_web_view, electron, ipc_main, ipc_renderer, context_bridge, xpc, content_provider, broadcast_receiver

## Deep-link, callback, and navigation
Words: deeplink, deep_link, scheme, intent, openurl, applink

**Custom-scheme and deep-link ambiguity**
Another app or page can invoke a route that mutates state, imports data, completes authentication, or selects an account without a current-session and one-time callback binding. Review URI normalization, duplicate query fields, scheme/host/path matching, exported activity/handler policy, and stale/replayed links.

**App and account handoff confusion**
OAuth, SSO, magic-link, invite, device pairing, passwordless, or payment callbacks return to the wrong installed app, profile, tenant, or pending transaction. Bind state to the initiating app identity, current session, account, provider, operation, and expiry.

**File-open and intent authority confusion**
An associated file, share intent, drag/drop item, pasteboard/clipboard record, notification action, or open-file event triggers a privileged operation without confirming content type, sender trust where applicable, current user intent, and final target.

## Webview and native-bridge
Words: webview, wkwebview, javascriptinterface, evaluatejavascript, bridge, loadurl

**Navigation-origin to bridge confusion**
Remote or attacker-controlled frames can reach a JavaScript/native bridge intended only for packaged content. Validate origin at call time and after every navigation, redirect, subframe creation, popup, and error/fallback page. URL-prefix checks and initial-load checks are insufficient.

**Over-broad native bridge capabilities**
Web content can select arbitrary files, commands, IPC methods, credentials, or system actions through a generic bridge. Check method allowlists, normalized arguments, user/tenant authority, gesture/confirmation requirements, and return-value disclosure.

**Webview file and universal access**
Remote content can read app-local files, privileged custom schemes, or internal origins because file access, universal access, mixed content, debug interfaces, or custom protocol handlers join origins unexpectedly. Missing a restrictive setting without reachable protected content is hardening.

## Local IPC and exported-component
Words: ipc, xpc, exported, contentprovider, broadcastreceiver, binder

**IPC peer-authentication gaps**
Unix sockets, named pipes, XPC, Binder, D-Bus, native messaging, RPC, shared memory, or loopback listeners accept a lower-trust peer without checking OS credentials, code identity, sandbox token, or channel ownership. Require a meaningful method or disclosure behind the channel.

**Claimed principal versus channel identity**
The authenticated process/channel belongs to one app or user, but request fields select another user, tenant, profile, or capability. Bind each method and resource to the peer credential rather than a caller-declared identifier.

**Exported service, activity, receiver, or provider overreach**
A mobile component or local automation endpoint is externally invokable and performs an operation intended for the app itself. Review final merged manifests, intent filters, permission/signature level, path grants, and alternate aliases. Manifest status unknown after packaging requires a finding of `low` confidence.

**IPC lifecycle and correlation confusion**
Predictable request IDs, reused handles, stale channels, inherited descriptors, world-writable socket paths, or restart behavior lets one peer answer, cancel, or reuse another peer's operation. Review creation permissions and cleanup of socket files, locks, ports, and shared mappings.

## Privileged-helper and local-file
Words: helper, setuid, sudo, chmod, chown, symlink

**Privileged helper as confused deputy**
A low-privilege caller can select a privileged command, file, service, user, or system setting without per-operation authorization. Review sudo/polkit/UAC/XPC helper rules and ensure the helper independently validates normalized arguments.

**Install, update, and repair path trust**
A privileged installer/helper reads manifests, scripts, packages, symlinks, working directories, or repair state writable by a lower-trust actor after authorization. Bind authorization to immutable content and safe destination paths.

**Local file ownership and TOCTOU**
The app checks a file/path then follows replacement, symlink, mount, or case/normalization changes during a privileged read/write. Use descriptor-relative operations and verify final ownership. Focus the Memory safety notes on parsing after the file is opened.

**Credential-store and local-secret boundary mismatch**
A keychain/keystore item, token file, backup, log, clipboard, notification preview, or local config is readable by another app/profile/user with less authority. Plaintext readable only by the same intended OS account is not automatically a vulnerability; state the lower-trust reader and credential power.

## Application-state and device-lifecycle
Words: logout, switch, notification, clipboard, keychain

**Account switch, logout, and device restore leakage**
Cached data, background tasks, widgets, notifications, local databases, webview storage, or biometric approvals survive logout/account change and appear under a later account. Review backup/restore and multi-profile behavior.

**Pending-action and user-presence confusion**
Notification, widget, shortcut, share sheet, biometric prompt, or deferred operation authorizes a different action than displayed, executes after expiry, or uses another profile's pending state. Bind confirmation to normalized action, resource, account, and current foreground state.

## Renderer isolation and preload exposure
Words: preload, context_isolation, node_integration, browser_window, web_preferences, sandbox

Look at webview or renderer creation options and preload scripts for any window that can load remote content. Context isolation and sandbox must be on, runtime integration off. The preload must expose narrow, argument-checked functions, not raw IPC handles or runtime modules.

## Notification, clipboard, and screen-capture surfaces
Words: notification, clipboard, screenshot, flag_secure, widget

Screens, notifications, widgets, share previews, and copy actions that show protected content: push payloads, lock-screen visibility, task-switcher snapshots, screen capture, and clipboard writes. Require minimal payloads, private visibility, capture protection on sensitive views, clipboard sensitivity marking with expiry, and clearing at logout and account switch.

## Link association binding
Words: assetlinks, applinks, associated, autoverify, intent

Look at domain association files and the link filters of the release manifest. Each association must name the exact package and current signing certificate; filters must use verified HTTPS hosts with narrow paths; debug and internal handlers must not be exported in release builds.

## Desktop protocol-handler registration and argument passing
Words: set_as_default_protocol_client, protocol_handler, url_scheme, desktop_entry, second_instance

Scheme registration command templates, launcher entries, and startup argument parsing: the URL must arrive as one quoted argument after an end-of-options marker, never through a shell or as a switch. Second-instance forwarding must authenticate its sender, and the primary instance must authorize the final route. Registration must be write-protected.

## Universal and app-link ownership scope
Words: applinks, assetlinks, associated, autoverify, intent

Domain-association files, associated-domain entitlements, and verified-link intent filters: each must name exact hosts, the narrowest paths, and only current app identities and signing fingerprints. Wildcard hosts or paths, several apps claiming one callback path, and unverified fallback filters must not receive callback tokens or pending state.

## Local-network discovery as authority
Words: mdns, bonjour, nsd, ssdp, discovery

Service advertisement, browse, and resolve code, and listener bind addresses: advertised records must carry no identifiers or secrets, and the resolved endpoint must require mutual authentication and per-method authorization independent of discovery data. Listeners meant for the local machine must bind to loopback and check the Host header.

## Presence result bound to a key operation
Words: biometric, lacontext, face_id, touch_id, crypto_object

Biometric and user-presence callbacks: success must release a key operation or signed challenge bound to the exact action, not a boolean that code trusts. Keys must be invalidated when enrollment changes, device-credential fallback must be a policy choice, and account, resource, and action must be re-checked before commit.

## Mutable delegated intents and intent forwarding
Words: pending_intent, flag_mutable, intent, get_parcelable_extra, start_activity

Creation of pending-intent and other delegated-action tokens, and exported components that relaunch an intent taken from the caller: tokens must be immutable and name an explicit target component; a component must not forward caller-supplied intents under its own identity. Declare the export attribute explicitly on every component.

## Incoming path, URI, and grant resolution
Words: content_resolver, open_file_descriptor, uri, persistable, grant

Handlers of incoming file paths, content URIs, and persisted grants: the handler must open the item once to a descriptor under the sender's grant, refuse targets inside the app's private storage and link or shortcut files, validate content from that descriptor, and drop the grant after use.

## Credential item attributes and weaker fallback copies
Words: keychain, k_sec_attr, keystore, shared_preferences, accessible

Credential-store item attributes and storage fallbacks: each item must set the narrowest access group, a lock-state class, device-only and non-syncable where the credential is device-bound, and an account-scoped key. A failed secure-store write must not fall back to a plaintext file or preferences copy.

## Backup inclusion rules and restore rebinding
Words: allow_backup, backup, full_backup_content, data_extraction_rules, restore

Backup and device-transfer rules in manifests and extraction-rule files, and restore or first-launch handlers: tokens, keys, and trusted-device state must be excluded or device-bound, and restored state must require reauthentication and rebinding to the current account, device, and installation before any consumer uses it.

## Pinning policy on every network stack
Words: pinning, certificate_pinner, network_security_config, trust_manager, urlsession

Network trust configuration, trust-evaluation callbacks, and every HTTP stack in the app (webview, background session, bundled SDKs): where pinning is required, one release policy must cover each stack and redirect host, exclude user-installed and debug trust anchors, carry a backup pin, and fail closed on error.

## Clipboard, capture, and notification surfaces
Words: clipboard, flag_secure, snapshot, notification, sensitive

Clipboard writes, window capture flags, background-snapshot handlers, and notification builders: copied secrets must be marked sensitive, local-only, and expiring; sensitive screens must block capture and redact the app-switcher snapshot; notifications must hide private content on the lock screen and on paired devices.

## Signing display bound to exact bytes
Words: transaction, signer, wallet, decode, display

Transaction decoding, simulation, and confirmation screens in signing software: the display must be derived from the exact bytes to be signed and show chain, target, spender, amount, and every nested or batched call; undecodable data must be flagged or refused; a simulation must be bound to current state.
