#pragma once
#include "xbt/lifetime_recorder.hpp"
namespace xbt {
inline constexpr std::uint32_t ledger_capacity=336;
struct LedgerSnapshot {
    bool coherent=false,usable=false;
    std::uint32_t faults{},sequence{};
    LifetimeTotals pool,contiguous;
    std::string reason;
};
// Double full-buffer read with independent active-slot/count/byte checks.
// No private pointer values in the returned aggregate.
LedgerSnapshot decode_lifetime_ledger(View first,View second);
// Verify monotonic counters and peaks within one locally reported run.
// Not proof of no reboot or of complete phase coverage.
bool ledger_progress(const LedgerSnapshot& previous,const LedgerSnapshot& next);
std::string ledger_json(const LedgerSnapshot&);
}
