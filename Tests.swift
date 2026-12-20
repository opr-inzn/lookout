import Foundation
@main struct Tests {
    static func main() async {
        let r = Reading.parse("domain_name_server (ip_mult): {203.0.113.5, 203.0.113.6}\nrouter (ip_mult): {192.168.1.1}", "  nameserver[0] : 203.0.113.5\n  nameserver[1] : 203.0.113.6\n  nameserver[0] : 203.0.113.5\n  nameserver[0] : fe80::1%en0")
        precondition(r.external && r.offered.count == 2 && r.system.count == 3 && r.router == "192.168.1.1")
        precondition(local("fe80::1%en0") && local("172.31.0.1") && !local("172.32.0.1") && !local("2606:4700:4700::1111"))
        precondition(Reading.parse("", "").all.isEmpty)
        precondition(!publicIP("100.64.1.1") && !publicIP("192.168.1.1") && publicIP("8.8.8.8"))
        let bogus = "x. 60 IN A 1.2.3.4"
        precondition(Audit.assess(bogus,negative:true) == "Unexpected answer")
        precondition(Audit.assess(bogus,negative:false) == "Unexpected answer")
        precondition(Audit.assess("",negative:true) == "Inconclusive")
        let fixed = ["1.0.0.1","1.1.1.1"]
        func probe(_ local: [String], _ host: String = "one.one.one.one") -> Comparison {
            Comparison(host: host, system: local, google: fixed, cloudflare: fixed)
        }
        precondition(probe(fixed.reversed()).result == .match)
        precondition(probe(["192.168.10.1"]).result == .unexpected)
        precondition(probe([]).result == .unknown)
        precondition(probe(["8.8.8.8"]).result == .different)
        precondition(probe(["17.1.1.2"],"account.apple.com").result == .variable)
        let baseline = Dictionary(uniqueKeysWithValues: MachineState.categories.map { ($0,"base") })
        func report(_ fingerprint: String, _ trusted: Bool?, _ key: String, _ gateway: String) -> Audit {
            var values = baseline
            values["User trust"] = fingerprint
            let machine = MachineState(fingerprints: values, connection: gateway, proxyEnabled: false)
            let cert = Certificate(host: "github.com", accepted: trusted, anchor: key, name: "Fixture")
            let checks = Checks(dns: [probe(fixed)], tls: [cert], machine: machine)
            return Audit(date: Date(), upstream: nil, labels: [:], invalid: "NXDOMAIN", fixed: "Expected addresses", checks: checks)
        }
        let prior = report("base",true,"A","first")
        let current = report("changed",false,"B","second")
        precondition(current.anomaly && !prior.anomaly && !prior.incomplete)
        precondition(current.changes(from:prior) == ["User trust","Network identity","github.com trust anchor","HTTPS validation"])
        precondition(report("base",nil,"A","first").incomplete)
        precondition(prior.changes(from:prior).isEmpty)
        let legacy = Audit(date: Date(), upstream: nil, labels: [:], invalid: "NXDOMAIN", fixed: "Expected addresses")
        let restored = try! JSONDecoder().decode(Audit.self, from: JSONEncoder().encode(legacy))
        precondition(restored.checks == nil)
        print("Offline tests passed")
        guard CommandLine.arguments.contains("--live") else { return }
        let live = Reading.scan().0
        let report = await Audit.run(live)
        print(report.title, report.checks?.dns.map { $0.result.rawValue } ?? [])
        print("Settings drift:", report.checks?.machine.changes(from: MachineState.capture(live)) ?? [])
        print("Passed. Live:",live.title,live.offered,live.system)
    }
}
