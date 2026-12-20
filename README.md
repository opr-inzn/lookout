# Lookout

A macOS menu bar app for comparing Wi-Fi DHCP offers with the DNS resolvers macOS lists. Lookout keeps up to 50 configurations locally and flags unexpected DNS answers.

## Build and run

On macOS with the Xcode command line tools installed, run

```sh
./build.sh
open Lookout.app
```

The build uses ad hoc signing for local use and has no Apple notarization.

## Privacy and limitations

Lookout checks local settings every 15 seconds. On startup, configuration changes, manual refresh and roughly every five minutes, it runs DNS probes through dig. Akamai’s Whoami service reports an upstream resolver on that path. Lookout sends public resolver addresses to IPwho.is for approximate location and operator information.

Different apps or VPNs may use other resolvers. The probes check a random .invalid name and ipv4only.arpa. Passing both checks cannot rule out compromise.

## Tests

The test executable also runs live probes and prints network details. Keep its output private.

```sh
mkdir -p .build
swiftc Network.swift Audit.swift Tests.swift -o .build/tests
.build/tests
```
