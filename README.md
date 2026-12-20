# Lookout

A macOS menu bar app that compares Wi-Fi DNS settings, samples DNS responses and checks HTTPS certificates. The dot on the menu bar icon calls attention to a change, unexpected result or incomplete check.

## Using Checks

Open **Checks** and expand a domain to compare the IPv4 and IPv6 answers from macOS, Google and Cloudflare. Expand an HTTPS check to inspect its certificate chain’s last certificate and SHA-256 fingerprint. Scroll down to see the settings captured on this Mac.

On a connection you independently trust, select **Save reference**. Lookout keeps this snapshot separately from the last 50 configurations. Switch networks and compare the results, then return to the original connection to see which changes remain. Acknowledging a change leaves the reference intact. Removing a reference and clearing history are separate actions.

## What Lookout observes

- Every 15 seconds it reads active interface DHCP (Wi-Fi when connected, otherwise the primary IPv4 interface) and macOS resolver settings. It runs a full check at launch, on network changes (debounced), on manual refresh and roughly every five minutes.
- The full check uses `dig` for a random `.invalid` name, `ipv4only.arpa` and Akamai’s Whoami service. Because `dig` reads `/etc/resolv.conf` directly over plaintext DNS, it may bypass `mDNSResponder`, encrypted DNS profiles (DoH/DoT) and VPN split-DNS. Public resolver IPs are sent to IPwho.is over an ephemeral session for approximate location and organization. A RIPEstat link opens only on request.
- It asks Google and Cloudflare over HTTPS about `one.one.one.one`, `dns.google` and `account.apple.com` (both `A` and `AAAA` records). The system comparison uses `dscacheutil` and may include cached results. Apple’s public addresses can vary by region within Apple/CDN prefixes. No browsing history is used.
- It makes HTTPS HEAD requests to `account.apple.com` and `github.com` using macOS trust evaluation. An anchor change can be legitimate. A locally trusted interceptor may also pass these checks. All probes share the Mac’s network path.
- Local SHA-256 fingerprints track user and administrator trust settings, current system proxy configuration, user configuration profile listings and enrollment status. The gateway ID combines the available network name, router address and gateway hardware address. It may be unavailable, change or be imitated. No location permission is requested.
- History and the optional reference are stored in local preferences. They include network names when available, IPs, probe results and fingerprints. Full profile payloads and private keys are never collected.

These checks cover specific names and moments. They can miss selective interception, other apps’ traffic, changes between samples and settings outside the current user’s visibility. They cannot establish that the Mac is free of malware or reconstruct past network activity.

## Build and test

On macOS 15 or later with Xcode command line tools, use an ad hoc build for development.

```sh
./build.sh
open Lookout.app
mkdir -p .build
swiftc -strict-concurrency=complete Network.swift Audit.swift Checks.swift Tests.swift -o .build/tests
.build/tests
```

Add `--live` to run the network probes and print local DNS details. Keep live output private.

## Developer ID release

Set `SIGN_IDENTITY` to a Developer ID Application identity and `NOTARY_PROFILE` to an existing `notarytool` Keychain profile. Run the following in a shell with both variables exported.

```sh
./build.sh
./notarize.sh
```

The signed build uses the hardened runtime and a secure timestamp, targets macOS 15.0+ as a universal (`arm64` + `x86_64`) binary and includes an app icon. The release script submits `Lookout.app` to Apple, staples and validates the ticket, checks Gatekeeper and packages the stapled app in `.build/Lookout.zip`.
