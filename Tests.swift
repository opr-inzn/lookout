import Foundation
@main struct Tests {
    static func main() async {
        // Reading.parse: DHCP braces, non-brace format, fallback router, scoped/unreachable filtering
        let r = Reading.parse(
            "domain_name_server (ip_mult): {203.0.113.5, 203.0.113.6}\nrouter (ip_mult): {192.168.1.1}",
            "  nameserver[0] : 203.0.113.5\n  nameserver[1] : 203.0.113.6\n  nameserver[0] : 203.0.113.5\n  nameserver[0] : fe80::1%en0"
        )
        precondition(r.external && r.offered.count == 2 && r.system.count == 3 && r.router == "192.168.1.1")
        let nonBrace = Reading.parse("router (ip): 10.0.0.1\ndomain_name_server (ip): 10.0.0.1", "")
        precondition(nonBrace.router == "10.0.0.1" && nonBrace.offered == ["10.0.0.1"])
        let malformedPacket = Reading.parse("router (ip): not-an-ip", "", "Ethernet", "en5", fallbackRouter: "192.168.50.1")
        precondition(malformedPacket.router == "192.168.50.1")
        let scopedDNS = """
        DNS configuration

        resolver #1
          nameserver[0] : 192.168.1.1
          reach    : 0x00020002 (Reachable,Directly Reachable Address)

        resolver #2
          nameserver[0] : 10.99.0.1
          reach    : 0x00000000 (Not Reachable)

        DNS configuration (for scoped queries)

        resolver #1
          nameserver[0] : 10.88.0.1
          reach    : 0x00020002 (Reachable)
        """
        let filtered = Reading.parse("", scopedDNS)
        precondition(filtered.system == ["192.168.1.1"])

        // IP classification & canonicalization
        precondition(local("fe80::1%en0") && local("172.31.0.1") && !local("172.32.0.1") && !local("2606:4700:4700::1111"))
        precondition(Reading.parse("", "").all.isEmpty)
        precondition(!publicIP("100.64.1.1") && !publicIP("192.168.1.1") && publicIP("8.8.8.8"))
        precondition(canonicalIP("2606:4700:4700:0:0:0:0:1111") == "2606:4700:4700::1111")

        // Audit.assess & comment line filtering
        let bogus = "x. 60 IN A 1.2.3.4"
        precondition(Audit.assess(bogus, negative: true) == "Unexpected answer")
        precondition(Audit.assess(bogus, negative: false) == "Unexpected answer")
        precondition(Audit.assess("", negative: true) == "Inconclusive")
        let commentTrick = "; fake 60 IN A 1.2.3.4\n;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1"
        precondition(Audit.assess(commentTrick, negative: true) == "NXDOMAIN")

        // Audit.parseUpstream TXT parsing
        precondition(Audit.parseUpstream("whoami.ds.akahelp.net.\t20\tIN\tTXT\t\"ns\" \"2620:fe:0::\"") == "2620:fe::")
        precondition(Audit.parseUpstream("whoami.ds.akahelp.net.\t20\tIN\tTXT\t\"ns\" \"8.8.8.8\"") == "8.8.8.8")
        precondition(Audit.parseUpstream("whoami.ds.akahelp.net.\t20\tIN\tTXT\t\"ns\" \"192.168.1.1\"") == nil)
        precondition(Audit.parseUpstream("; comment \"ns\" \"8.8.8.8\"") == nil)
        precondition(Audit.parseUpstream("whoami.ds.akahelp.net.\t20\tIN\tTXT\t\"other\" \"ns\" \"8.8.8.8\"") == nil)

        // Directory.formatLabel empty org fallback
        precondition(Directory.formatLabel(country: "Germany", org: "", isp: "Example ISP") == "Germany · Example ISP")
        precondition(Directory.formatLabel(country: "Germany", org: "   ", isp: "") == "Germany · Unknown network")
        precondition(Directory.formatLabel(country: "", org: "Org", isp: "ISP") == nil)

        // MachineState helpers: multi-line arp, proxy detection, nil<->value changes
        let multiArp = """
        ? (192.168.1.1) at aa:bb:cc:dd:ee:01 on en5 ifscope [ethernet]
        ? (192.168.1.1) at aa:bb:cc:dd:ee:02 on en0 ifscope [ethernet]
        """
        precondition(MachineState.gatewayMAC(from: multiArp, device: "en0") == "aa:bb:cc:dd:ee:02")
        precondition(MachineState.gatewayMAC(from: "? (192.168.1.1) at (incomplete) on en0 ifscope [ethernet]", device: "en0") == nil)
        precondition(MachineState.gatewayMAC(from: "noise (192.168.1.1) xx aa:bb:cc:dd:ee:02 yy en0", device: "en0") == nil)
        precondition(MachineState.hasEnabledProxy("<dictionary> {\n  HTTPEnable : 1\n}"))
        precondition(MachineState.hasEnabledProxy("<dictionary> {\n  ProxyAutoDiscoveryEnable : 1\n}"))
        precondition(!MachineState.hasEnabledProxy("<dictionary> {\n  FTPPassive : 1\n  ExcludeSimpleHostnames : 1\n  ExceptionsList : Enable : 1\n}"))

        let partial = MachineState(fingerprints: ["User trust": "a"], connection: "gw1", proxyEnabled: false)
        let full = MachineState(fingerprints: ["User trust": "a", "Proxies": "p"], connection: "gw1", proxyEnabled: true)
        precondition(full.changes(from: partial) == ["Proxies"])
        precondition(partial.changes(from: full) == ["Proxies"])

        // Comparison: IPv4 + IPv6 AAAA parsing, IPv6 hijack detection, account.apple.com hijack detection
        let dscacheSample = """
        name: one.one.one.one
        ipv6_address: 2606:4700:4700:0:0:0:0:1001
        ipv6_address: 2606:4700:4700::1111

        name: one.one.one.one
        ip_address: 1.0.0.1
        ip_address: 1.1.1.1
        ip_address: 1.1.1.1
        """
        precondition(Comparison.parseSystem(dscacheSample) == ["1.0.0.1", "1.1.1.1", "2606:4700:4700::1001", "2606:4700:4700::1111"])

        let fixed = ["1.0.0.1", "1.1.1.1", "2606:4700:4700::1001", "2606:4700:4700::1111"]
        func probe(_ local: [String], _ host: String = "one.one.one.one") -> Comparison {
            Comparison(host: host, system: local, google: fixed, cloudflare: fixed)
        }
        precondition(probe(["1.1.1.1", "1.0.0.1"]).result == .match)
        precondition(probe(["2606:4700:4700:0:0:0:0:1111"]).result == .match)
        precondition(probe(["1.0.0.1", "1.1.1.1", "2600::1"]).result == .different)
        precondition(probe(["192.168.10.1"]).result == .unexpected)
        precondition(probe([]).result == .unknown)
        precondition(probe(["8.8.8.8"]).result == .different)
        precondition(probe(["17.1.1.2"], "account.apple.com").result == .variable)
        precondition(probe(["45.33.32.156"], "account.apple.com").result == .different)
        let appleSplit = Comparison(host: "account.apple.com", system: ["17.171.11.100"], google: ["17.171.11.100"], cloudflare: ["17.32.213.100"])
        precondition(appleSplit.result == .match)

        // Audit.changes: settings, gateway appearing/disappearing, host-matched TLS/DNS, upstream fallback
        let baseline = Dictionary(uniqueKeysWithValues: MachineState.categories.map { ($0, "base") })
        func report(_ fingerprint: String, _ trusted: Bool?, _ key: String, _ gateway: String?, upstream: String? = nil, labels: [String: String] = [:]) -> Audit {
            var values = baseline
            values["User trust"] = fingerprint
            let machine = MachineState(fingerprints: values, connection: gateway, proxyEnabled: false)
            let cert = Certificate(host: "github.com", accepted: trusted, anchor: key, name: "Fixture")
            let checks = Checks(dns: [probe(fixed)], tls: [cert], machine: machine)
            return Audit(date: Date(), upstream: upstream, labels: labels, invalid: "NXDOMAIN", fixed: "Expected addresses", checks: checks)
        }
        let prior = report("base", true, "A", "first")
        let current = report("changed", false, "B", "second")
        precondition(current.anomaly && !prior.anomaly && !prior.incomplete)
        precondition(current.changes(from: prior) == ["User trust", "Network identity", "github.com trust anchor", "HTTPS validation"])
        precondition(report("base", nil, "A", "first").incomplete)
        precondition(prior.changes(from: prior).isEmpty)

        // Gateway disappearing, dual-stack same ISP (no false alarm), and actual provider change
        let lostGateway = report("base", true, "A", nil, upstream: "2620:fe::")
        let withUpstream = report("base", true, "A", "first", upstream: "9.9.9.9", labels: ["9.9.9.9": "Exampleland · Example ISP"])
        precondition(lostGateway.changes(from: withUpstream) == ["Network identity"])
        let sameProviderV6 = report("base", true, "A", "first", upstream: "2620:fe::", labels: ["2620:fe::": "Exampleland · Example ISP"])
        precondition(sameProviderV6.changes(from: withUpstream).isEmpty)
        let diffProvider = report("base", true, "A", "first", upstream: "8.8.8.8", labels: ["8.8.8.8": "United States · Google LLC"])
        precondition(diffProvider.changes(from: withUpstream) == ["Upstream provider or country"])

        // WatchState: banner icon consistency, incomplete Mark reviewed suppression, checked==nil guard
        let cleanReading = Reading(name: "Wi-Fi", device: "en0", router: "192.168.1.1", offered: ["192.168.1.1"], system: ["192.168.1.1"])
        let otherReading = Reading(name: "Wi-Fi", device: "en0", router: "10.0.0.1", offered: ["10.0.0.1"], system: ["10.0.0.1"])
        let t1 = Date(timeIntervalSince1970: 1000)
        let t2 = Date(timeIntervalSince1970: 2000)
        let refEvent = Event(time: t1, reading: cleanReading, audit: prior, changes: nil)
        let cafeEvent = Event(time: t2, reading: otherReading, audit: prior, changes: ["Wi-Fi or DNS settings"])

        let unreviewedDiff = WatchState(history: [cafeEvent, refEvent], reference: refEvent, reviewed: t1, checked: t2)
        precondition(unreviewedDiff.needsReview && unreviewedDiff.warning && unreviewedDiff.showsWarningIcon && unreviewedDiff.canAcknowledge)

        let reviewedDiff = WatchState(history: [cafeEvent, refEvent], reference: refEvent, reviewed: t2, checked: t2)
        precondition(!reviewedDiff.needsReview && !reviewedDiff.warning && !reviewedDiff.differences.isEmpty)
        precondition(reviewedDiff.headline == "Different from reference" && reviewedDiff.showsWarningIcon && !reviewedDiff.canAcknowledge)

        let incompleteEvent = Event(time: t2, reading: otherReading, audit: report("base", nil, "A", "first"), changes: nil)
        let incompleteState = WatchState(history: [incompleteEvent, refEvent], reference: refEvent, reviewed: t1, checked: t2)
        precondition(incompleteState.needsReview && incompleteState.warning && !incompleteState.canAcknowledge)

        precondition(incompleteState.headline == "One check didn’t finish")
        precondition(incompleteState.message.contains("github.com") && incompleteState.message.contains("Retry"))
        precondition(current.explanation?.contains("Don’t bypass") == true)
        let missing = Audit(date: Date(), upstream: nil, labels: [:], invalid: "Inconclusive", fixed: "Inconclusive", checks: incompleteEvent.audit?.checks)
        precondition(missing.missingChecks.count == 3 && missing.title == "Some checks didn’t finish")
        let rejected = Audit(date: Date(), upstream: nil, labels: [:], invalid: "Inconclusive", fixed: "Inconclusive", checks: current.checks)
        precondition(rejected.title == "Don’t sign in on this network")
        let redirect = Audit(date: Date(), upstream: nil, labels: [:], invalid: "Unexpected answer", fixed: "Inconclusive")
        precondition(redirect.explanation?.contains("nonexistent") == true)
        var outage = report("base", nil, "A", "first")
        let fixture = outage.checks!
        outage.checks = Checks(dns: [probe([])], tls: fixture.tls, machine: fixture.machine)
        let failed = Event(time: t1, reading: cleanReading, audit: outage)
        let recovery = Event(time: t2, reading: cleanReading, audit: prior, changes: prior.changes(from: outage))
        precondition(recovery.changes == ["DNS comparison", "HTTPS validation"])
        precondition(recovery.transitions(from: failed).contains("DNS · one.one.one.one · Unavailable → Passed"))
        precondition(recovery.transitions(from: failed).contains("HTTPS · github.com · Unavailable → Accepted"))
        precondition(recovery.transitions(from: nil).isEmpty)
        let recovered = WatchState(history: [recovery, failed], reference: nil, reviewed: nil, checked: t2)
        precondition(recovered.recovered && !recovered.warning)
        let danger = Event(time: t1, reading: cleanReading, audit: rejected)
        let afterDanger = WatchState(history: [recovery, danger], reference: nil, reviewed: nil, checked: t2)
        precondition(!afterDanger.recovered && afterDanger.headline == "Checks now pass" && afterDanger.message.contains("History"))

        // Rejected cert without anchor is an anomaly, not an incomplete check
        let rejectedNoAnchor = Audit(
            date: Date(), upstream: nil, labels: [:], invalid: "NXDOMAIN", fixed: "Expected addresses",
            checks: Checks(dns: [probe(fixed)], tls: [Certificate(host: "github.com", accepted: false, anchor: nil, name: nil)], machine: prior.checks!.machine)
        )
        precondition(rejectedNoAnchor.anomaly && !rejectedNoAnchor.incomplete && rejectedNoAnchor.missingChecks.isEmpty)
        let acceptedNoAnchor = Audit(
            date: Date(), upstream: nil, labels: [:], invalid: "NXDOMAIN", fixed: "Expected addresses",
            checks: Checks(dns: [probe(fixed)], tls: [Certificate(host: "github.com", accepted: true, anchor: nil, name: nil)], machine: prior.checks!.machine)
        )
        precondition(!acceptedNoAnchor.anomaly && acceptedNoAnchor.incomplete && acceptedNoAnchor.missingChecks == ["Certificate for github.com"])

        // Consistent headline/message priority (proxy + upstream change, multiple trust anchors)
        let proxyMachine = MachineState(fingerprints: baseline, connection: "first", proxyEnabled: true)
        let proxyAudit = Audit(
            date: Date(), upstream: "8.8.8.8", labels: ["8.8.8.8": "United States · Google LLC"],
            invalid: "NXDOMAIN", fixed: "Expected addresses",
            checks: Checks(dns: [probe(fixed)], tls: [Certificate(host: "github.com", accepted: true, anchor: "A", name: "Fixture")], machine: proxyMachine)
        )
        let proxyEvent = Event(time: t2, reading: cleanReading, audit: proxyAudit, changes: ["Upstream provider or country"])
        let proxyState = WatchState(history: [proxyEvent, refEvent], reference: nil, reviewed: t1, checked: t2)
        precondition(proxyState.headline == "A proxy is enabled" && proxyState.message.contains("proxy"))

        let twoAnchorsEvent = Event(time: t2, reading: cleanReading, audit: prior, changes: ["account.apple.com trust anchor", "github.com trust anchor"])
        let twoAnchorsState = WatchState(history: [twoAnchorsEvent, refEvent], reference: nil, reviewed: t1, checked: t2)
        precondition(twoAnchorsState.headline == "Certificate authority changed")
        precondition(twoAnchorsState.message.contains("account.apple.com and github.com"))

        // Transitions format empty reading fields as Unavailable and report interface changes
        let emptyReading = Reading(name: "Wi-Fi", device: "en5", router: "", offered: [], system: ["192.168.1.1"])
        let switchedEvent = Event(time: t2, reading: emptyReading, audit: prior, changes: ["Wi-Fi or DNS settings"])
        let switchedLines = switchedEvent.transitions(from: refEvent)
        precondition(switchedLines.contains("Interface · en0 → en5"))
        precondition(switchedLines.contains("Router · 192.168.1.1 → Unavailable"))
        precondition(switchedLines.contains("DHCP · 192.168.1.1 → Unavailable"))

        // Legacy reference without checks is ignored by WatchState.differences
        let legacyRef = Event(time: t1, reading: otherReading, audit: Audit(date: t1, upstream: nil, labels: [:], invalid: "NXDOMAIN", fixed: "Expected addresses"), changes: nil)
        precondition(WatchState(history: [refEvent], reference: legacyRef, reviewed: t1, checked: t2).differences.isEmpty)

        let loadingState = WatchState(history: [refEvent], reference: refEvent, reviewed: t1, checked: nil)
        precondition(loadingState.differences.isEmpty && !loadingState.needsReview)

        // Legacy Codable backward compatibility
        let legacy = Audit(date: Date(), upstream: nil, labels: [:], invalid: "NXDOMAIN", fixed: "Expected addresses")
        let restored = try! JSONDecoder().decode(Audit.self, from: JSONEncoder().encode(legacy))
        precondition(restored.checks == nil)

        // Device parsing: identity, hostile strings, built-in hardware and virtual disks
        let stick: [String: Any] = ["idVendor": 0x0781, "idProduct": 0x5581, "USB Vendor Name": "SanDisk", "USB Product Name": " Ultra\n",
                                    "USB Serial Number": "4C53", "locationID": 1]
        let usb = Device.usb(stick)!
        precondition(usb.name == "SanDisk Ultra" && usb.detail == "USB · 0781:5581 · Serial 4C53")
        precondition(Device.usb(stick.merging(["Built-In": true]) { $1 }) == nil && Device.usb([:]) == nil)
        precondition(Device.usb(["idVendor": 1, "idProduct": 2, "bDeviceClass": 9])?.name == "Unnamed USB device")
        precondition(Device.usb(stick.merging(["USB Product Name": String(repeating: "x", count: 5000)]) { $1 })!.name.count < 100)
        precondition(Device.thunderbolt(["Route String": 0, "Device Model Name": "iOS"]) == nil)
        precondition(Device.thunderbolt(["Route String": 1, "Device Vendor Name": "CalDigit", "Device Model Name": "TS4"])?.name == "CalDigit TS4")
        let drive: [String: Any] = ["DAMediaWhole": true, "DADeviceInternal": false, "DADeviceProtocol": "USB", "DADeviceModel": "Extreme SSD", "DAMediaSize": 1_000_000_000]
        precondition(Device.disk(drive)?.name == "Extreme SSD")
        precondition(Device.disk(drive.merging(["DADeviceInternal": true]) { $1 }) == nil)
        precondition(Device.disk(drive.filter { $0.key != "DADeviceInternal" }) != nil)
        precondition(Device.disk(drive.merging(["DADeviceInternal": true, "DAMediaRemovable": true]) { $1 }) != nil)
        precondition(Device.disk(drive.merging(["DADeviceProtocol": "Disk Image"]) { $1 }) == nil)
        precondition(Device.disk(drive.merging(["DADeviceProtocol": "Virtual Interface"]) { $1 }) == nil)
        precondition(Device.disk(drive.merging(["DAMediaWhole": false]) { $1 }) == nil)
        precondition(Device.disk(drive.merging(["DAMediaContent": "EF57347C-0000-11AA-AA11-00306543ECAC"]) { $1 }) == nil)

        // ActivityState: first run baseline, duplicates, ordering, gaps between sessions, limit
        var log = ActivityState()
        log.begin(firstRun: true, asleep: false, locked: false, at: t1)
        log.reconcile(found: [usb.key: usb], complete: true, at: t1)
        precondition(log.events.count == 1 && log.events[0].detail == "Already connected: SanDisk Ultra")
        log.connect(usb, at: t1)
        precondition(log.events.count == 1)
        precondition(log.session(.woke, at: t1) == nil && log.session(.unlocked, at: t1) == nil)
        precondition(log.session(.slept, at: t1 + 5) != nil && log.session(.slept, at: t1 + 6) == nil)
        precondition(log.session(.locked, at: t1 + 7) != nil)
        precondition(log.session(.woke, at: t1 + 10) != nil && log.session(.unlocked, at: t1 + 12) != nil)
        log.disconnect(usb.key, at: t1 + 8)
        precondition(log.events.map(\.kind) == [.unlocked, .woke, .disconnected, .locked, .slept, .started])
        log.disconnect(usb.key, at: t2)
        precondition(log.events.count == 6)
        precondition(try! JSONDecoder().decode(ActivityState.self, from: JSONEncoder().encode(log)) == log)
        // Launching while asleep and locked keeps the first wake and unlock, even before devices are compared
        log.begin(firstRun: false, asleep: true, locked: true, at: t2)
        precondition(log.events[0].detail == "The previous session ended unexpectedly")
        precondition(log.session(.woke, at: t2 + 1) != nil && log.session(.unlocked, at: t2 + 1) != nil)
        log.reconcile(found: [usb.key: usb], complete: true, at: t2)
        precondition(log.events[2].kind == .connected && log.events[2].detail!.hasSuffix("Found when Lookout started"))
        log.add(Activity(time: t2 + 2, kind: .stopped))
        log.begin(firstRun: false, asleep: false, locked: false, at: t2 + 3)
        precondition(log.events[0].detail == nil)
        log.reconcile(found: [:], complete: false, at: t2 + 3)
        precondition(log.events[0].kind == .started && log.present.count == 1)
        log.reconcile(found: [:], complete: true, at: t2 + 3)
        precondition(log.events[0].kind == .disconnected && log.present.isEmpty)
        let old = #"{"events":[],"present":{},"asleep":false,"locked":false}"#
        precondition(try! JSONDecoder().decode(ActivityState.self, from: Data(old.utf8)).baseline == nil)
        for i in 0..<600 { log.add(Activity(time: t2 + 10 + Double(i), kind: .locked)) }
        precondition(log.events.count(where: { $0.kind == .locked }) == ActivityState.limit && log.events[0].time == t2 + 609)
        // A device that keeps reconnecting only pushes out other device entries
        let unlock = Activity(time: t2 + 700, kind: .unlocked)
        log.add(unlock)
        for i in 0..<600 {
            log.connect(usb, at: t2 + 701 + Double(i))
            log.disconnect(usb.key, at: t2 + 701.5 + Double(i))
        }
        precondition(log.events.contains(unlock) && log.events.count(where: { $0.name != nil }) == ActivityState.limit)
        // A replaced log is mentioned, together with the devices found
        var fresh = ActivityState()
        fresh.begin(firstRun: true, asleep: false, locked: false, at: t1, note: "The previous log is missing")
        fresh.reconcile(found: [usb.key: usb], complete: true, at: t1)
        precondition(fresh.events[0].detail == "The previous log is missing. Already connected: SanDisk Ultra")
        precondition(singleLine("a\nb\u{202E}c") == "abc")
        precondition(singleLine("A" + String(repeating: "\u{301}", count: 500)).unicodeScalars.count == 80)

        // ntfy addresses
        precondition(Ntfy.endpoint(Ntfy.newTopic()) != nil && Ntfy.newTopic() != Ntfy.newTopic())
        precondition(Ntfy.endpoint(" https://push.example.com:8443/my_topic\n") != nil)
        for bad in ["", "two words", "ntfy.sh/topic", "http://ntfy.sh/topic", "https://ntfy.sh/", "https://ntfy.sh/a/b", "https://u:p@ntfy.sh/a", "https://ntfy.sh/a?b=c"] {
            precondition(Ntfy.endpoint(bad) == nil)
        }

        precondition(Ntfy.endpoint(" my_topic\n")?.absoluteString == "https://ntfy.sh/my_topic")
        precondition(Ntfy.displayName("https://ntfy.sh/topic") == "topic")
        precondition(Ntfy.topicName("https://ntfy.sh/topic") == "topic" && Ntfy.topicName("https://push.example.com:8443/topic") == "topic")
        precondition(Ntfy.displayName("https://push.example.com/topic") == "https://push.example.com/topic")

        precondition(Ntfy.unlockMessage(t1, source: nil).hasPrefix("Unlocked at "))
        precondition(Ntfy.unlockMessage(t1, source: ChatGPT.note) == ChatGPT.note + ". " + Ntfy.unlockMessage(t1, source: nil))

        let target = Ntfy.endpoint("https://ntfy.sh/topic")!
        let plain = Ntfy.request("Mac unlocked", "At 5:43\u{202F}PM", photo: nil, to: target)
        precondition(plain.httpBody == Data("At 5:43\u{202F}PM".utf8) && plain.value(forHTTPHeaderField: "Filename") == nil)
        let pictured = Ntfy.request("Mac unlocked", "At 5:43\u{202F}PM", photo: Data([1, 2]), to: target)
        precondition(pictured.httpBody == Data([1, 2]) && pictured.value(forHTTPHeaderField: "Filename") == "unlock.jpg")
        precondition(pictured.value(forHTTPHeaderField: "Message")?.allSatisfy(\.isASCII) == true)
        precondition(Ntfy.outcome(status: 200, body: Data(#"{"id":"x","event":"message"}"#.utf8)) == .sent)
        precondition(Ntfy.outcome(status: 200, body: Data("<html>Sign in</html>".utf8)) == .intercepted)
        precondition(Ntfy.outcome(status: 302, body: Data()) == .intercepted && Ntfy.outcome(status: 403, body: Data()) == .rejected)
        precondition(Ntfy.outcome(status: 429, body: Data()) == .busy && Ntfy.outcome(status: 503, body: Data()) == .busy)

        print("Offline tests passed")
        guard CommandLine.arguments.contains("--live") else { return }
        let live = await Reading.scan().0
        let liveReport = await Audit.run(live)
        print(liveReport.title, liveReport.checks?.dns.map { $0.result.rawValue } ?? [])
        let secondCapture = await MachineState.capture(live)
        print("Settings drift:", liveReport.checks?.machine.changes(from: secondCapture) ?? [])
        print("Passed. Live:", live.title, live.offered, live.system)
    }
}
