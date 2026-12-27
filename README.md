# Lookout

A macOS menu bar app that compares Wi-Fi DNS settings, samples DNS responses and checks HTTPS certificates. It also logs connected devices, wakes and unlocks. Requires macOS 26 or later on a Mac with Apple silicon. The dot on the menu bar icon calls attention to a change, unexpected result or incomplete check.

<img src="Screenshot.png" width="394" alt="Lookout’s DNS tab with example data. No anomalies detected, and the router handles DNS.">

## Using Checks

Open **Checks** and expand a domain to compare the IPv4 and IPv6 answers from macOS, Google and Cloudflare. Expand an HTTPS check to inspect its certificate chain’s last certificate and SHA-256 fingerprint. Scroll down to see the settings captured on this Mac.

On a connection you independently trust, select **Save reference**. Lookout keeps this snapshot separately from the last 50 configurations. Switch networks and compare the results, then return to the original connection to see which changes remain. Acknowledging a change leaves the reference intact. Removing a reference and clearing history are separate actions.

## What Lookout observes

- Every 15 seconds it reads active interface DHCP (Wi-Fi when connected, otherwise the primary IPv4 interface) and macOS resolver settings. It runs a full check at launch, on network changes (debounced), when you click **Retry** after a failed check, and roughly every five minutes.
- The full check uses `dig` for a random `.invalid` name, `ipv4only.arpa` and Akamai’s Whoami service. Because `dig` reads `/etc/resolv.conf` directly over plaintext DNS, it may bypass `mDNSResponder`, encrypted DNS profiles (DoH/DoT) and VPN split-DNS. Public resolver IPs are sent to IPwho.is over an ephemeral session for approximate location and organization. A RIPEstat link opens only on request.
- It asks Google and Cloudflare over HTTPS about `one.one.one.one`, `dns.google` and `account.apple.com` (both `A` and `AAAA` records). The system comparison uses `dscacheutil` and may include cached results. Apple’s public addresses can vary by region within Apple/CDN prefixes. No browsing history is used.
- It makes HTTPS HEAD requests to `account.apple.com` and `github.com` using macOS trust evaluation. An anchor change can be legitimate. A locally trusted interceptor may also pass these checks. All probes share the Mac’s network path.
- Local SHA-256 fingerprints track user and administrator trust settings, current system proxy configuration, user configuration profile listings and enrollment status. The gateway ID combines the available network name, router address and gateway hardware address. It may be unavailable, change or be imitated. No location permission is requested.
- History and the optional reference are stored in local preferences. They include network names when available, IPs, probe results and fingerprints. Full profile payloads and private keys are never collected.

These checks cover specific names and moments. They can miss selective interception, other apps’ traffic, changes between samples and settings outside the current user’s visibility. They cannot establish that the Mac is free of malware or reconstruct past network activity.

## Activity

**Activity** lists USB devices, Thunderbolt devices and drives as they connect and disconnect, and when the display wakes or sleeps and the Mac locks or unlocks. Lookout logs this only while it runs, so turn on **Open at Login**. At launch it compares connected devices with the last session and notes any difference. A device that was attached and removed in between leaves no trace. Just after the Mac wakes, devices that drop out for less than four seconds aren’t logged, because USB reconnects then.

- A drive usually appears twice, once as a USB or Thunderbolt device and once as a drive with its capacity. Disk images are ignored. Displays, Bluetooth devices, power adapters and charge-only cables aren’t logged.
- The display can wake without anyone present, for example for a notification. macOS doesn’t report failed unlock attempts to apps. Lock and unlock events come from system notifications that other software could imitate, so Lookout only believes them once macOS reports the same state.
- Device names and serial numbers come from the device and can be imitated.
- If ChatGPT’s Computer Use seems to have unlocked the Mac, the entry and its ntfy alert say so. Lookout looks for the cover ChatGPT puts over the screen in the first two seconds and checks that OpenAI signed it. macOS doesn’t tell apps who unlocked the Mac, so this is a strong hint, not proof. A missing note doesn’t rule ChatGPT out.
- **Take a photo on unlock** is off by default and needs camera access. It uses the built-in camera or, without one, a connected webcam. The camera light turns on. The built-in camera doesn’t work with the lid closed.
- **Send an ntfy notification on unlock** is off by default. It posts “Mac unlocked”, the time and, if it applies, the ChatGPT note to the ntfy topic shown, by default a random one on ntfy.sh. Device details are never sent. Topics on ntfy.sh have no password, so keep the topic name private. While the Mac is offline, behind a login page or the server is busy, Lookout keeps trying for up to an hour, not counting sleep. An entry says so until its alert is out. Quitting waits up to five seconds for a pending alert, but force quitting doesn’t. Rarely, an alert can arrive twice. Turning notifications off or changing the topic cancels waiting alerts. A photo that is deleted or switched off while waiting isn’t uploaded.
- When photos and notifications are both on, the alert includes the photo. This uploads it to the ntfy server, where anyone who knows the topic can see it until the server deletes it. The alert waits for the camera, usually a few seconds. Without a photo, or if the server refuses it, only the text is sent.
- **Mark as Read** above the log clears the log and deletes its photos right away, leaving one “Activity cleared” entry.
- The last 500 device entries, 500 display entries and 500 others are kept with their photos in `~/Library/Application Support/local.inzn.Lookout/Activity`, readable only by your user account. Nothing is uploaded unless notifications are on. Backups such as Time Machine include them, also after you clear the log. If the log can’t be read, Lookout sets the folder aside, starts a new one and says so. It also mentions a missing log.
- The log isn’t tamper-proof. Anyone using your unlocked account, and any app running in it, can quit Lookout, change its settings, or edit and delete the log. An alert that already reached your phone is the only record they can’t change here.
- Ad hoc builds have no stable identity, so macOS may ask for camera access again after each rebuild. Sign with `SIGN_IDENTITY` to avoid this.

## Updates

Lookout uses [Sparkle](https://sparkle-project.org) to check this repository’s latest release once a day. GitHub sees your IP address and Lookout’s version when it does. No other information is sent. Click the circular arrow at the bottom left to check yourself. When there is a new version, an update button takes the arrow’s place. It installs only when you choose to. If an even newer version comes out before you install, checking again offers that one instead, even if you’ve already downloaded the older one. Updates must be signed with Lookout’s key. The feed must be too, but if its signature keeps failing for 20 days, Sparkle offers updates without release notes. The update itself still has to be signed.

To turn off automatic checks, run `defaults write local.inzn.Lookout SUEnableAutomaticChecks -bool false` and reopen Lookout.

## Build and test

On a Mac with Apple silicon, macOS 26 or later and Xcode command line tools, use an ad hoc build for development.

```sh
./build.sh
open Lookout.app
mkdir -p .build
swiftc -strict-concurrency=complete Network.swift Audit.swift Checks.swift Notify.swift Activity.swift Tests.swift -o .build/tests
.build/tests
```

Add `--live` to run the network probes and print local DNS details. Keep live output private.

## Developer ID release

Set `SIGN_IDENTITY` to a Developer ID Application identity and `NOTARY_PROFILE` to an existing `notarytool` Keychain profile. Run the following in a shell with both variables exported.

```sh
./build.sh
./notarize.sh
```

The signed build uses the hardened runtime and a secure timestamp, targets macOS 26.0+ on Apple silicon (`arm64`) and includes an app icon. The release script submits `Lookout.app` to Apple, staples and validates the ticket, checks Gatekeeper and packages the stapled app in `.build/Lookout.zip`.

### Publish on GitHub

Raise both version numbers in `build.sh`, commit and push `main`, then run the following with the same variables exported.

```sh
./release.sh [notes.md]
```

It runs the offline tests, builds, notarizes and publishes a GitHub release tagged with the version, including the signed `appcast.xml` that installed copies read. The private update key is in the login keychain under the `lookout` account. Keep a backup, because installed copies can’t be updated without it. Without a notes file, it lists the commits since the last release. To replace the latest release without a new version, raise only `CFBundleVersion`, commit and push, then run `./release.sh --replace [notes.md]`. It swaps the files, moves the tag to the new commit and keeps the current notes unless you pass a file. Installed copies are offered the higher build.

Set `NOTARY_KEYCHAIN` if the notary profile isn’t in the default keychain.

## License

[MIT](LICENSE)
