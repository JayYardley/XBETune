#pragma once
#include "xbt/memory_policy.hpp"
#include "xbt/arena_highwater.hpp"
#include "xbt/lifetime_ledger.hpp"
#include "xbt/device_recorder.hpp"
#include "xbt/surface_ledger.hpp"
#include <variant>
namespace xbt {
enum class ProbeKind : std::uint32_t { metrics=1,ledger=2,arena=3,device=4,surface=5 };
struct ProbeSpec {
    ProbeKind kind{};
    std::uint32_t site{},capacity{};
    bool operator==(const ProbeSpec&)const=default;
};
// Independently supplied host contract; no runtime identity attestation.
// Experiment is a preassigned plan identity, never self-hash of the XBE.
struct ProbeContract {
    MemoryScope scope;
    Sha256 candidate{},experiment{},run_id{};
    std::vector<ProbeSpec> probes;
};
using ProbeValue=std::variant<std::optional<MetricsSnapshot>,LedgerSnapshot,ArenaPeak,DeviceSnapshot,SurfaceLedgerSnapshot>;
enum class ProbeAcquisition { double_sample,unavailable,publication };
struct ProbeObservation {ProbeSpec spec;ProbeValue value;
    ProbeAcquisition acquisition=ProbeAcquisition::double_sample;std::uint32_t generation{};
};
struct ProbeReport {
    ProbeContract intended;
    Sha256 report_hash{};
    std::uint32_t sequence{};
    std::vector<ProbeObservation> observations;
    bool mailbox_report=false;
};
ProbeReport decode_probe_report(View,const ProbeContract&);
std::string probe_report_json(const ProbeReport&);
// Separate expanded view: keep canonical archived JSON byte-compatible.
std::string probe_report_details_json(const ProbeReport&);
// Derive local artifact hashes; the wire only binds experiment/run IDs.
// Caller must retain the original independently selected contract.
ProbeContract make_probe_contract(const Xbe& original,const Xbe& candidate,View ini,View hardware,
    std::string relative_xbe,const Sha256& experiment,const Sha256& run,std::span<const ProbeSpec>);
}
