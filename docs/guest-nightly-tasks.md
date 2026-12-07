# Guest-declared nightly tasks

This module lets installed guests replace their own **data-only task list** without
adding BGTask identifiers to LiveContainer's Info.plist. Five host identifiers
cover local 03:00, 04:00, 05:00, 06:00 and 07:00 opportunities. The first actual
wake in 03:00–08:00 claims the local calendar date persistently, cancels the other
slots and queues the next night before executing work. Cancellation, expiration
or failure consumes that night; there is no same-night retry. iOS may delay or
omit every opportunity. `earliestBeginDate` is not an alarm.

The host registers its five handlers before UIApplicationMain, ahead of guest
bundle/home spoofing. A cold wake therefore does not depend on the guest's Dart,
Swift or native code being loaded. LiveProcess does not register host handlers.
The task list is read from disk each wake, not compiled into the container.

## Guest API

Call the Objective-C class `LCGuestBackgroundTasks` inside a running guest (for
Flutter, use a native MethodChannel adapter). The header is
`LiveContainer/BackgroundTasks/LCGuestBackgroundTasks.h`. The class is already in
the loaded Shared framework; a guest can resolve it with NSClassFromString and
send these selectors without statically linking a second copy.

```objc
NSError *error = nil;
[LCGuestBackgroundTasks setAuthorization:authorizationHeader
                                forTask:@"refresh" error:&error];
BOOL registered = [LCGuestBackgroundTasks replaceTasks:@[@{
    @"id": @"refresh",
    @"handler": @"https-post",
    @"url": @"https://your-api.example/device/refresh",
    @"authenticated": @YES,
    @"body": @{@"attemptId": @"${attemptId}", @"night": @"${night}"}
}] error:&error];
```

The backend must authenticate this device, enforce authorization, make installation
requests idempotent, and perform signing/installation itself. A 2xx response means
**the request was accepted**, not that an IPA was installed. `${attemptId}` expands
to one new UUID per dispatch; `${night}` to the claimed local date. Expansion applies
to JSON string values only. Unknown handlers/fields, HTTP, URL credentials,
fragments, duplicate IDs and oversized manifests are rejected.

`replaceTasks:` replaces the entire current container's list atomically. Use `[]`
to unregister all tasks. Delete unused Keychain items with
`setAuthorization:nil forTask:...`. The manifest lives in the guest's
`Library/Application Support/LiveContainer/BackgroundTasks/manifest.json` and must
contain no secrets. Store a complete Authorization header in the virtualized
Keychain with `setAuthorization:forTask:error:`; set `authenticated` to true so a
missing/locked credential fails closed instead of making an anonymous request.

## User control and execution

The user must enable **Allow nightly background tasks** in this guest's app
settings. It is off by default and independent of a guest manifest. Consent applies
to the guest's internal containers; external bookmarked containers are deliberately
not scanned. The host derives the owner/container from installed app metadata,
rejects path escapes and manifest symlinks, and rechecks declarations/consent before
each dispatch. Removing the guest, disabling consent or unregistering a task takes
effect without editing host identifiers. Limits: 8 tasks per container, 64 per
night, 64 KiB manifest, 8 KiB per declaration, sequential HTTPS requests, 20-second
request deadline, no redirects, no cookies/cache. No URL, token or response body is
written to the result file.

Before work, the host posts one warning with **Cancel tonight** and waits a full
60 seconds. Cancel invalidates the pending dispatch and cancels an in-flight
request; it cannot recall work already accepted by a server. Without authorized
notifications it skips the batch. Focus settings, delivery and available background
time remain controlled by iOS; a wake may expire during the warning. Unrelated
notification delegate methods are forwarded. The consent switch is available in
LiveContainer's normal app settings, not the guest's screen.

VPN is **not** controlled by this SDK. The HTTPS request may activate an already
installed compatible On Demand rule. Provisioning the VPN/profile, ensuring its
route to the API and disconnecting it afterward are separate application/server
responsibilities. No specific VPN provider, Apple account, signing key, device or
RuAppStore deployment is embedded in this module.

Host Keychain reads use the declared container's group and account namespace,
bypassing the currently loaded classic guest's group hook. This follows existing
LiveContainer group virtualization; it is not a new OS sandbox between native
guests. Only install guests you trust. Tasks are declarations for compiled host
handlers, never arbitrary guest code, JS, library paths or shell commands.

Non-secret last-run summary: host `Library/Application Support/LiveContainer/
NightlyTasks/LastRun.plist`. Persistent date claim files prevent repeats after a
crash. Accepted backend work should also use durable server-side idempotency.

## Validation

- `bash Tests/BackgroundTasks/run.sh`: manifest validation, dynamic registration,
  removal, opt-in/ownership, symlink rejection, 03–07 dates and eight independent
  processes competing for one night claim.
- `bash Tests/BackgroundTasks/run-simulator.sh <booted-simulator-UUID>`: standalone
  harness with the production host warning code, notification doubles, a real
  60-second wait, single dispatch, and Cancel invalidating a second batch. Inspect
  the harness's `Documents/result.txt` after 65 seconds. It never sends network
  requests and is not an overnight scheduling test.
- Build `LiveContainer` for iphoneos with signing disabled for compilation checks.
  The project's existing ARM assembly cannot build for an x86_64 simulator.
- Signed-device follow-up: guest SDK Keychain interoperability (classic +
  Multitask), background warning/action delivery, cold wake with guest selected,
  actual overnight delivery and backend install completion. These require their
  own end-to-end device run and must not be inferred from Simulator results.
