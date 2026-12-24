# Releasing Covee

Covee is released as open source under the [Apache 2.0 license](../LICENSE). A release is built by `scripts/release.py` on a Mac, from a committed version of the code, and published as a GitHub release.

## What a release contains

| File | For |
| --- | --- |
| `covee_<version>_darwin_arm64.tar.gz`, `…_darwin_amd64.tar.gz` | the `covee` command on Macs with Apple silicon or Intel |
| `covee_<version>_linux_amd64.tar.gz`, `…_linux_arm64.tar.gz` | the `covee` command on Linux |
| `Covee.dmg` | the Mac app (Apple silicon, macOS 15 or later), on a disk image signed with the Developer ID, notarized by Apple and stapled, so it opens without a warning even offline. The name is the same in every release, so `releases/latest/download/Covee.dmg` always downloads the newest; the volume and the app carry the version |
| `Covee-<version>.zip` | the same notarized Mac app, zipped: what an installed Covee downloads to update itself. Named per version so its signature always describes one exact build |
| `appcast.xml` | the feed Sparkle reads, describing that zip, its length, its EdDSA signature and the lowest macOS it runs on. `releases/latest/download/appcast.xml` always describes the newest release, so the app's `SUFeedURL` never changes |
| `SHA256SUMS` | checking the downloads |

Each archive carries `LICENSE`, `NOTICE` and `THIRD_PARTY_LICENSES.txt`, the license of every Go module compiled into it, as the Tailscale, Headscale and other licenses require. The `covee` command embeds the server it installs, so one download is all a network administrator needs. Linux devices join with the standard Tailscale client. The iPhone app goes through TestFlight, separately.

## Making a release

```sh
python3 scripts/release.py build --version 0.1.0
python3 scripts/release.py publish --version 0.1.0
# after publishing the draft on GitHub:
python3 scripts/release.py tap --version 0.1.0
```

`build` refuses uncommitted changes and exports the commit, so only committed files are released. It runs every test, builds the four `covee` archives with the server payload embedded, signs and notarizes the Mac builds, builds and notarizes the Mac app with `apple_release.py`, puts it on a disk image that it signs, notarizes, staples and checks with Gatekeeper, zips that same notarized app and signs the zip for Sparkle, and writes everything into `dist/release/<version>/` with `manifest.json`, `notes.md`, the Homebrew formula `covee.rb` (the CLI) and cask `covee-cask.rb` (the Mac app). It takes about as long as the Mac app's notarization plus the tests.

Publish **every** file in `dist/release/<version>/`, including `Covee-<version>.zip` and `appcast.xml`: without them an installed Covee cannot update itself, and it will keep saying it is up to date. The appcast's `sparkle:version` is the app's `CFBundleVersion` (the build stamp), which is what Sparkle compares, while `sparkle:shortVersionString` is the version a person reads.

`publish` tags the built commit `v<version>`, pushes the tag and creates a **draft** GitHub release on `covee-io/covee` with the files and notes. Nothing is public until the draft is published on GitHub. It refuses a build that skipped tests or the Mac app, or whose files changed afterwards.

`tap`, once the release is published, commits the formula and the cask to `covee-io/homebrew-tap`, so that `brew install covee-io/tap/covee` installs the CLI and `brew install --cask covee-io/tap/covee` the Mac app. It refuses a release that is still a draft, whose downloads would not work yet.

The Mac app's version comes from `MARKETING_VERSION` in `native/apple/project.yml`; `build` stops if it does not match `--version`.

## The iPhone app in TestFlight

```sh
python3 scripts/apple_release.py testflight --upload
```

builds the iPhone app for the App Store, checks the Apple Distribution signature, the TestFlight entitlements and the privacy manifests (`App/PrivacyInfo.xcprivacy`, `PacketTunnel/PrivacyInfo.xcprivacy`), and uploads it through the Apple account signed in to Xcode. Without `--upload` it stops after the checks. The app is **Covee Network** in App Store Connect (the name "Covee" was taken; the phone still shows Covee), bundle ID `io.covee.ios`. The internal group **Covee testers** receives every new build automatically; App Store Connect users on the team can be added to it, up to 100. The export-compliance answer (standard encryption only, no documents needed) is recorded as `ITSAppUsesNonExemptEncryption` in the app's Info.plist. The App Store itself accepts VPN apps only from organization developer accounts.

## What a signed release needs

- **A Mac with Xcode**, Go, Python 3 and the AWS CLI. `publish` and `tap` also need the GitHub CLI (`gh`), signed in with push access to `covee-io/covee` and `covee-io/homebrew-tap`; `--repo` and `--tap` name other repositories.
- **The team's Apple account, signed in to Xcode.** `apple_release.py` signs the Mac app with Xcode-managed signing and sends it to Apple's notary service through that account. The app itself needs no local certificate.
- **A Developer ID Application certificate, with its private key, in the login keychain**, for the team `87LFD98HJU`: `TEAM` in `scripts/release.py` and the default `--team` of `scripts/apple_release.py`. `build` finds it with `security find-identity -v -p codesigning` and signs the Mac `covee` builds and the disk image with it. Create one in Xcode (Settings → Accounts → Manage Certificates → + → Developer ID Application) or at developer.apple.com (Certificates → + → Developer ID Application). Without it, `build` stops. `--unsigned` lets the Mac `covee` builds go unsigned, and the release notes then say so, but the disk image is always signed: a build without the certificate also needs `--skip-app`, which `publish` refuses.
- **An App Store Connect API key for notarization**, in AWS Systems Manager Parameter Store in `us-east-1`: the `.p8` file's text as the SecureString `/covee/release/notary-key`, its key ID as `/covee/release/notary-key-id` and the issuer ID as `/covee/release/notary-issuer`. A team key with the Developer role is enough. The AWS CLI must be signed in with permission to read and decrypt them. `build` writes the key to a private temporary file for each upload and never prints it. The names and the region are constants at the top of `scripts/release.py` (`NOTARY_KEY`, `NOTARY_KEY_ID`, `NOTARY_ISSUER`, `REGION`), and `python3 scripts/release.py --help` lists them; no option changes them.
- **Sparkle's signing key**, as the SecureString `/covee/release/sparkle-ed-private-key` in Parameter Store, read and decrypted like the notary key. Its public half is `SUPublicEDKey` in `native/apple/Config/macOS-App-Info.plist`. `build` signs each update zip with it; the app refuses an update whose signature does not match that public key. **Never replace this pair**: every installed Covee carries the public half, so a new key strands them all. Make it once with `generate_keys` (below) and keep both copies.
- **Sparkle's tools, unpacked once.** `sign_update` comes from Sparkle's own release, pinned to `SPARKLE_VERSION` in `scripts/release.py`, not from Xcode's package cache:

  ```sh
  V=2.11.1   # SPARKLE_VERSION
  mkdir -p .cache/covee/sparkle/$V && cd .cache/covee/sparkle/$V
  curl -sL -O "https://github.com/sparkle-project/Sparkle/releases/download/$V/Sparkle-for-Swift-Package-Manager.zip"
  ditto -x -k Sparkle-for-Swift-Package-Manager.zip dist
  ./dist/bin/generate_keys      # once ever: prints SUPublicEDKey, stores the private key in the keychain
  ./dist/bin/generate_keys -x ed-private.key   # then: aws ssm put-parameter --type SecureString … ; delete the file
  ```

  `build` stops with these instructions if the folder is missing. When the pinned Sparkle version changes, unpack the new one and check whether the package checksum in its `Package.swift` still matches.
- **The Homebrew tap**: the public repository `covee-io/homebrew-tap` holds `Formula/covee.rb` and `Casks/covee.rb`, which `release.py tap` updates after each published release. The cask sets `auto_updates true`, because Covee updates itself and `brew upgrade` should leave it alone.

Certificates expire. Note the Developer ID certificate's expiry date, shown in Keychain Access and under Certificates on developer.apple.com, and make a new one before it passes: `build` uses only a valid certificate, so it stops at signing once the old one has expired.
