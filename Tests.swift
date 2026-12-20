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
        let live = Reading.scan().0
        print(await Audit.run(live))
        print("Passed. Live:",live.title,live.offered,live.system)
    }
}
