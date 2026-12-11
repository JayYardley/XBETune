#pragma once
#include "xbt/analysis.hpp"

namespace xbt {
// Explicit, reviewed experimental whole-instruction immediate changes.
// Rebuild original and candidate analyses internally, never trust a supplied
// snapshot. This is structural verification, NOT game or hardware approval.
// No mixed data/code, opcode changes, branch edits, hooks or output file.
Transaction apply_immediate_experiment(const Xbe&,const Sha256&,
    std::span<const Recipe>,const Limits& limits={},std::stop_token stop={});

// Portable native binary rollback journal, independent of game bytes outside
// changed ranges. SHA256 checksum detects corruption, not authenticity.
// Does not deserialize or authorize executable patch recipes.
Bytes encode_journal(const Transaction&);
Transaction decode_journal(View);
}
