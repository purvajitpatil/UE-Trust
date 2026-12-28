// Exposes per-UE traffic from UERANSIM's tunnel interfaces to Prometheus.
//
// Each UE's TUN interface is matched to its SUPI through the nr-ue log line
//   Connection setup for PDU session[1] is successful, TUN interface[uesimtun0, 10.60.0.1] is up.
// nr-ue prefixes that line with the IMSI only when it runs several UEs, so a
// single-UE log is given as  --ue-log imsi-208930000000003=/path/ue.log

#include <prometheus/collectable.h>
#include <prometheus/exposer.h>
#include <prometheus/metric_family.h>

#include <csignal>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

struct UeLog {
    std::string supi;  // empty when the log carries its own prefixes
    std::string path;
};

struct Counters {
    std::uint64_t rxBytes{}, rxPackets{}, txBytes{}, txPackets{};
};

static std::map<std::string, Counters> readInterfaces(const std::string &path) {
    std::map<std::string, Counters> out;
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;  // the two header lines
        const auto start = line.find_first_not_of(' ');
        std::istringstream v(line.substr(colon + 1));
        Counters c;
        std::uint64_t skip;
        v >> c.rxBytes >> c.rxPackets;
        for (int i = 0; i < 6; ++i) v >> skip;
        v >> c.txBytes >> c.txPackets;
        if (v) out[line.substr(start, colon - start)] = c;
    }
    return out;
}

class UeTraffic : public prometheus::Collectable {
  public:
    UeTraffic(std::vector<UeLog> logs, std::string netdev)
        : logs_(std::move(logs)), netdev_(std::move(netdev)) {}

    std::vector<prometheus::MetricFamily> Collect() const override {
        const auto owners = readOwners();
        const auto interfaces = readInterfaces(netdev_);
        prometheus::MetricFamily bytes{"uetrust_ue_bytes_total", "Bytes on the UE tunnel interface",
                                       prometheus::MetricType::Counter, {}};
        prometheus::MetricFamily packets{"uetrust_ue_packets_total", "Packets on the UE tunnel interface",
                                         prometheus::MetricType::Counter, {}};
        for (const auto &[name, supi] : owners) {
            const auto it = interfaces.find(name);
            if (it == interfaces.end()) continue;  // the session has gone
            // What the host transmits into the tunnel is the UE's uplink.
            add(bytes, supi, name, "uplink", it->second.txBytes);
            add(bytes, supi, name, "downlink", it->second.rxBytes);
            add(packets, supi, name, "uplink", it->second.txPackets);
            add(packets, supi, name, "downlink", it->second.rxPackets);
        }
        return {bytes, packets};
    }

  private:
    // Interface name -> SUPI. Later lines win, because names are reused.
    std::map<std::string, std::string> readOwners() const {
        static const std::regex up(R"(TUN interface\[([^,\]]+), [^\]]*\] is up)");
        static const std::regex prefix(R"(\[(?:imsi-)?(\d{14,15})\|)");
        std::map<std::string, std::string> owners;
        for (const auto &log : logs_) {
            std::ifstream in(log.path);
            std::string line;
            while (std::getline(in, line)) {
                if (line.find("TUN interface[") == std::string::npos) continue;
                std::smatch tun, id;
                if (!std::regex_search(line, tun, up)) continue;
                std::string supi = log.supi;
                if (std::regex_search(line, id, prefix)) supi = "imsi-" + id[1].str();
                if (!supi.empty()) owners[tun[1].str()] = supi;
            }
        }
        return owners;
    }

    static void add(prometheus::MetricFamily &family, const std::string &supi, const std::string &interface,
                    const char *direction, std::uint64_t value) {
        prometheus::ClientMetric m;
        m.label = {{"supi", supi}, {"interface", interface}, {"direction", direction}};
        m.counter.value = static_cast<double>(value);
        family.metric.push_back(std::move(m));
    }

    std::vector<UeLog> logs_;
    std::string netdev_;
};

int main(int argc, char **argv) {
    std::string listen = "127.0.0.1:9464", netdev = "/proc/net/dev";
    std::vector<UeLog> logs;
    const std::string usage =
        "usage: ue_exporter --ue-log [imsi-<15 digits>=]<nr-ue log> [--ue-log ...] [--listen host:port]\n";
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (i + 1 >= argc) {
            std::cerr << usage;
            return arg == "--help" ? 0 : 2;
        }
        const std::string value = argv[++i];
        if (arg == "--listen") {
            listen = value;
        } else if (arg == "--netdev") {
            netdev = value;  // for tests
        } else if (arg == "--ue-log") {
            const auto eq = value.find('=');
            const bool named = value.rfind("imsi-", 0) == 0 && eq != std::string::npos;
            logs.push_back(named ? UeLog{value.substr(0, eq), value.substr(eq + 1)} : UeLog{"", value});
        } else {
            std::cerr << usage;
            return 2;
        }
    }
    if (logs.empty()) {
        std::cerr << usage;
        return 2;
    }

    // Block the signals before the server starts its threads, then wait for one.
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &signals, nullptr);
    try {
        auto traffic = std::make_shared<UeTraffic>(std::move(logs), netdev);
        prometheus::Exposer exposer{listen};
        exposer.RegisterCollectable(traffic);
        std::cout << "listening on http://" << listen << "/metrics" << std::endl;
        int received = 0;
        sigwait(&signals, &received);
    } catch (const std::exception &e) {
        std::cerr << "cannot start on " << listen << ": " << e.what() << '\n';
        return 1;
    }
    return 0;
}
