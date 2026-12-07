"""Usage: python3 verify-vault-identities.py BOOTED_SIMULATOR_ID /path/to/LiveContainer.app"""

import argparse
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
import uuid


def run(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True).stdout.strip()


def write_plist(path, value):
    path.write_bytes(plistlib.dumps(value))


def install_fixture(work, production, device, bundle_id, version, secondary, entitlements):
    app = work / (bundle_id + ".app")
    app.mkdir(exist_ok=True)
    scheme = "livecontainer2" if secondary else "livecontainer"
    info = dict(CFBundleExecutable="VaultIdentity", CFBundleIdentifier=bundle_id,
                CFBundleName="VaultIdentity", CFBundleVersion=str(version), CFBundlePackageType="APPL",
                CFBundleShortVersionString="1.0", MinimumOSVersion="16.0",
                CFBundleURLTypes=[dict(CFBundleURLSchemes=[scheme])])
    if secondary:
        info["PrimaryLiveContainerTeamId"] = "LCFIX00001"
    write_plist(app / "Info.plist", info)
    entitlements["application-identifier"] = "LCFIX00001." + bundle_id
    signing = app / "Signing.plist"
    write_plist(signing, entitlements)
    der = work / "simulated.der"
    run("derq", "query", "-f", "xml", "-i", signing, "-o", der, "--raw")
    frameworks = app / "Frameworks"
    frameworks.mkdir(exist_ok=True)
    for name in ("LiveContainerShared", "LiveContainerSwiftUI"):
        source = production / "Frameworks" / (name + ".framework")
        if not (frameworks / source.name).exists():
            shutil.copytree(source, frameworks / source.name, symlinks=True)
    sdk = run("xcrun", "--sdk", "iphonesimulator", "--show-sdk-path")
    run("xcrun", "--sdk", "iphonesimulator", "clang", "-target", "arm64-apple-ios16.0-simulator",
        "-isysroot", sdk, "-fobjc-arc", "-fmodules", "-fmodules-cache-path=" + str(work / "modules"),
        "-F", frameworks, "-framework", "Foundation", "-framework", "Security",
        "-framework", "LiveContainerShared", "-framework", "LiveContainerSwiftUI",
        "-Wl,-rpath,@executable_path/Frameworks", "-Wl,-sectcreate,__TEXT,__entitlements," + str(signing),
        "-Wl,-sectcreate,__TEXT,__ents_der," + str(der), Path(__file__).with_name("VaultIdentityProbe.m"),
        "-o", app / "VaultIdentity")
    run("codesign", "--force", "--sign", "-", "--timestamp=none", app)
    run("xcrun", "simctl", "install", device, app)


def verify(device, production):
    # Use a separate simulated team and unique bundle IDs so no user install or key can be touched.
    suffix = uuid.uuid4().hex[:12]
    primary, secondary = [f"org.livecontainer.identity.{label}-{suffix}" for label in ("primary", "secondary")]
    container = str(uuid.uuid4()).upper()
    groups = plistlib.loads((Path(__file__).resolve().parents[1] / "entitlements.xml").read_bytes())["keychain-access-groups"]
    entitlements = {"keychain-access-groups": [s.replace("$(AppIdentifierPrefix)", "LCFIX00001.") for s in groups],
                    "com.apple.developer.team-identifier": "LCFIX00001"}
    with tempfile.TemporaryDirectory(prefix="lc-vault-identities-") as tmp:
        work = Path(tmp)
        def launch(bundle_id, phase):
            output = run("xcrun", "simctl", "launch", "--console", device, bundle_id, phase, container)
            if f"Vault fixture passed ({phase})" not in output:
                raise RuntimeError(output)
            print(f"Passed {phase}", flush=True)
        try:
            install_fixture(work, production, device, primary, 1, False, entitlements)
            launch(primary, "enroll")
            launch(primary, "reset")
            data = Path(run("xcrun", "simctl", "get_app_container", device, primary, "data"))
            cloned_entitlements = plistlib.loads((data / "Documents/secondary-signing.plist").read_bytes())
            install_fixture(work, production, device, secondary, 1, True, cloned_entitlements)
            launch(secondary, "secondary")
            install_fixture(work, production, device, primary, 2, False, cloned_entitlements.copy())
            launch(primary, "missing-entitlement")
            install_fixture(work, production, device, primary, 3, False, entitlements)
            launch(primary, "update")
        finally:
            # All mutations below are scoped to the two fresh test bundle IDs.
            subprocess.run(["xcrun", "simctl", "launch", "--console", device, primary, "cleanup", container],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for bundle_id in (secondary, primary):
                subprocess.run(["xcrun", "simctl", "uninstall", device, bundle_id],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("production", type=Path)
    args = parser.parse_args()
    try:
        verify(args.device, args.production.resolve())
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.stdout)
