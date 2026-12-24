<!-- Portions adapted from cloudflare/security-audit-skill, Copyright (c) 2025-2026 Cloudflare, Inc., MIT License. See NOTICE. -->

# Memory safety
Paths: *.c, *.cc, *.cpp, *.cxx, *.h, *.hh, *.hpp, *.hxx, **/ffi/**, **/native/**, **/kernel/**
Words: unsafe, memcpy, memmove, malloc, ffi, strcpy, sizeof, reinterpret_cast, transmute, cgo, from_raw

## Bounds, integer, and representation
Words: memcpy, memmove, strcpy, strncpy, sprintf, sizeof, overflow, wrapping, checked_add, as_ptr, uninit

**Out-of-bounds read or write**
A length, offset, index, or terminator reaches a fixed or allocated buffer without a correct bound. Recalculate available headroom after prefixes, alignment, padding, and terminators. Check both source and destination capacity, and whether a short input is read before its declared length is trusted.

**Integer overflow, underflow, truncation, and signedness**
Review attacker-controlled arithmetic before allocation, copy, loop, indexing, and pointer operations. High-hit patterns include `a - b` with `b > a`, `count * element_size`, additions near the type maximum, negative values converted to unsigned, 64-bit lengths narrowed to 32-bit fields, and sentinel values such as `-1` becoming a large size. Confirm which checked representation is later used.

**Unit and pointer-depth confusion**
Code mixes bytes, elements, code units, pages, words, wire units, or nested pointer element sizes. Compare the unit at parse, validation, allocation, API boundary, and copy. A bounds check using the same wrong unit as the allocation is still wrong.

**Uninitialized or partially initialized data**
A buffer, padding, struct field, or vector capacity is returned, compared, hashed, serialized, or passed across a trust boundary before initialization. Require an observable consumer and realistic output length; stack allocation by itself is not disclosure.

## Lifetime, type, and concurrency
Words: free, unsafe, mutex, atomic, refcount, retain, static_cast, dynamic_cast, transmute

**Use-after-free, stale view, and double free**
Owners are released while callbacks, wait queues, timers, iterators, borrowed slices, or cached raw pointers can still use them. Review every error, cancellation, close, and realloc path. For embedded notification anchors, each free path must drain or detach all observers.

**Type confusion and invalid downcast**
A tag, vtable, union discriminator, object kind, or foreign handle is checked differently from the representation later read. Look for unchecked dynamic casts, stale tags after reuse, and serialized types whose validated element differs from the element consumed. Confirm a wrong-type read or write locally without extending the test beyond the violated invariant.

**Reference-count and ownership races**
Non-atomic retain/release, a check followed by an unlocked use, or inconsistent ownership across threads can free or mutate an object during access. Compare fast, error, shutdown, and compatibility paths for the same lock and ownership rules.

**Shared-state races and TOCTOU**
Concurrent parser streams, global caches, lazy initialization, signal handlers, and resource teardown can invalidate bounds, policy, or pointers established earlier. Verify the race with a repeatable local schedule, barrier, or thread sanitizer; a hypothetical interleaving without a security-relevant state transition remains a finding of `low` confidence.

**Lock-order, deadlock, and starvation**
Externally reachable operations acquire locks in inconsistent order or hold them across callbacks and blocking I/O. Report under availability only when bounded input can stop shared progress; otherwise record it for fixing as a concurrency defect.

## FFI and ABI
Words: ffi, extern, cgo, repr, c_char, cstr, cstring, jni, napi, bindgen

**Pointer-length and ownership contract mismatch**
Caller and callee disagree on who allocates, frees, pins, or mutates a buffer, how long a pointer remains valid, or whether a length is bytes or elements. Trace both sides of every `extern`, CGo/JNI/Python/native binding, and generated wrapper. Check null, zero length, aliasing, and callback retention.

**Layout, alignment, and enum disagreement**
Foreign code receives a struct, bitfield, packed record, callback signature, integer width, enum, or calling convention that differs by architecture or build flag. Verify `repr`, packing, alignment, endianness, and ABI-specific types. An in-repo declaration mismatch can be confirmed locally; an opaque foreign implementation requires a finding of `low` confidence.

**Unwind, exception, and thread-affinity violations**
Exceptions or panics cross an ABI that forbids unwinding, callbacks run after teardown, or APIs requiring one runtime thread are invoked elsewhere. Review error conversion and cancellation. Confirm whether the process aborts or state is corrupted before assigning impact.

## Binary loading and runtime
Words: dlopen, loadlibrary, plugin, elf, relocation, jit, mmap

**Library, plugin, and executable search-order trust**
A privileged process loads a library, plugin, runtime image, or helper from a path writable by a less-trusted principal, or resolves a bare name through an attacker-influenceable working directory or environment. Compare intended installation ownership with each fallback and compatibility search path. A user loading their own plugin into their own process is not a boundary violation.

**Missing artifact identity or signature binding**
A loader verifies one file or metadata record but maps a different image because path resolution, file replacement, architecture slices, or embedded resources are not bound to the check. Supply-channel authenticity belongs in the Supply chain and release notes; this class covers the local verification-to-map gap.

**Malformed binary metadata and relocation handling**
Offsets, counts, sections, relocations, symbols, bytecode, or debug metadata are trusted before range, overlap, and representation checks. Test parsers with bounded local fixtures and sanitizers. Separate memory corruption from a safely rejected malformed file.

**JIT and generated-code consistency**
Validator, interpreter, optimizer, and generated code disagree about types, bounds, side effects, or lifetime. Diff optimized and unoptimized paths using the same local input. Confirm a process-integrity effect; output variance that stays within language semantics is not a finding.

**Unload, reload, and teardown safety**
Live function pointers, callbacks, worker threads, or data views survive module unload or runtime reset. Review shutdown and failed-load cleanup as closely as startup.

## Kernel and privileged-interface
Words: ioctl, copy_from_user, copy_to_user, syscall, kernel, driver

**User-copy bounds and repeated reads**
A syscall, ioctl, driver, or kernel parser derives a trusted fact from user memory then reads the same mutable address again. Copy the full request once or revalidate the later copy. Also audit size, direction, and access checks at each user-copy primitive.

**Privileged object lifecycle and dispatch consistency**
Externally reachable objects have unbalanced retain/release, teardown without observer drain, unchecked selector/table indices, or duplicated compatibility paths that omit a guard. Diff each dispatch and free path side by side.

**Under-authorized powerful interfaces**
A device node, admin socket, helper, or management API validates shape but not the caller's authority over the resource. Establish actual interface ownership and reachability; permissions or sandbox policy outside the repository make this a finding of `low` confidence.

## Boot-stage verification, version floor, and measurement
Words: bootloader, firmware, rollback, measur, tpm, secure_boot

Every boot-stage transfer of control, including recovery, fallback slot, and optional-component paths: the stage must be verified with a non-revoked key, compared with a version floor held in hardware-protected monotonic state, and measured over the exact bytes executed; boot must halt on any error.

## Bus requester windows and device-written descriptors
Words: iommu, dma, descriptor, mmio, pcie

Driver and firmware code that programs bus translation tables or register windows, or reads addresses and lengths from device-written descriptors: each requester must have default-deny, bounded windows in force before enable and after every reset; device-supplied values must be range-checked without truncation.

## Hardware-backed key command policy
Words: keystore, secure_element, trustzone, tee, hsm, pkcs11

Command handlers of secure elements, trusted applications, and key stores: root keys must be non-exportable; each handle must be checked for caller identity, object type, and lifecycle state; imported wrapped keys must be authenticated and bound to one use; a key must not serve two derivation purposes.

## Externally controlled format string
Words: printf, sprintf, snprintf, vsnprintf, syslog

Every call to a variadic formatting, system-log, or logging function, and each wrapper that forwards an argument as the format: the format must be a constant or a vetted catalog entry. Text from input, a peer, or a translation file must go only in data arguments.

## Double free and invalid deallocation
Words: free, kfree, dealloc, release, cleanup

Every release call on error labels, cancellation, retry, and close paths: each allocation must have one release owner, the handle must be cleared or marked moved after transfer, and the release must use the matching allocator of the same runtime, on the original base pointer.

## Privileged command shape and version validation
Words: ioctl, syscall, netlink, reserved, copy_from_user

Each syscall, ioctl, netlink, or driver command handler: unknown flags, non-zero reserved or trailing bytes, and a declared size below the known minimum must be rejected before dispatch. Native and compatibility entry points must convert to one canonical request that a single validator checks.

## Namespace and object ownership at the final operation
Words: capable, ns_capable, setuid, user_ns, cap_sys_admin

The privilege check in each device, ioctl, admin-socket, and setuid-helper operation: it must evaluate privilege against the namespace that owns the target object, not the caller's own namespace, and then check ownership of the specific object. A capability alone, or a successful open, is not authorization.

## Lengths forwarded to a device
Words: dma, firmware, mailbox, doorbell, ring

Lengths, counts, and addresses that a handler forwards to hardware, firmware, or a shared device buffer: each must be checked against the size of the mapped or allocated region, using the kernel-owned copy of the request, not a value that the caller or device can change afterwards.

## Endpoint creation mode and secondary commands
Words: mknod, debugfs, sysfs, umask, chmod

The mode, owner, and group given where code creates a device node, debug file, or management socket: they must admit only the intended callers. Debug and compatibility commands on the same endpoint must apply the same authorization check as the main command.

## Variadic calls and binding version drift
Words: ffi, variadic, ctypes, cgo, bindgen

Calls to variadic foreign functions, and bindings written by hand or generated from headers: each variadic argument must be cast to the exact promoted type the callee reads. Layout assertions or a version check must tie the declarations to the library version that is linked.

## WebAssembly host boundary
Words: wasm, wasi, preopen, import_object, host_function

The import linker, preopened directories, and each host function of a WebAssembly embedder: imports must come from an explicit allowlist; guest offsets and lengths must be range-checked with overflow-safe arithmetic against current memory size; handles and table entries must be validated against the calling instance.

## Guest-reachable privileged surface
Words: seccomp, virtio, vhost, hypervisor, broker

Syscall filter definitions, virtual device and shared-filesystem lists, and broker method tables: filters must default to deny, check architecture and alternate ABI numbers, and compare full-width arguments; devices must be the minimum needed; brokers must reject unknown methods and authorize each batch item as decoded.
