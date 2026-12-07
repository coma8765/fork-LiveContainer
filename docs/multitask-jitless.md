# Multitask JITLess without a shared App Group

Personal Team signing can leave LiveContainer and LiveProcess without an App
Group. The main app can read its imported certificate while LiveProcess cannot;
on iOS 26+ the child then fails with the JITLess setup error.

When no usable App Group exists, the parent writes the existing imported identity
to one protected private file and passes a security-scoped bookmark in the normal
extension launch request. Unchanged contents are not rewritten, so concurrently
launched guests keep valid bookmarks. The directory is mode 0700 and file 0600,
with CompleteUntilFirstUserAuthentication protection on iOS. Symlinks are rejected.

LiveProcess removes this capability before logging the request, reads the file
while its scope is active, releases that scope, and keeps the identity only in
process memory. Its existing certificate/password accessors use that override.
No raw certificate or password is carried in appInfo, no shared entitlement is
added, and no guest settings or permanent certificate copy are written in the
extension container. A new launch gets a fresh handoff after an app update.

App Group installations and launches without an imported certificate retain their
existing path. Guests still require LiveContainer's normal JITLess patch/signing.
This is not an isolation boundary against native code loaded into LiveContainer.

Run `Tests/SigningIdentity/run.sh` for transport, validation, capability stripping,
permissions, inode stability and symlink checks. On an iPhone signed without App
Groups, import an existing certificate, launch a guest in Multitask, close it,
update the containing app, and repeat. Also check an App Group installation and
invalid/unreadable bookmark errors. The earlier runtime prototype was tested on
an iPhone; the source integration needs its own signed-device test.
