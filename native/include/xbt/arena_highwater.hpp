#pragma once
#include "xbt/arena.hpp"
namespace xbt {
inline constexpr std::uint32_t arena_highwater_bytes=32;
struct ArenaPeak {
    bool coherent=false,usable=false;
    std::uint32_t faults{},updates{},peak_bytes{},last_bytes{},capacity_bytes{};
    std::string reason;
};
ArenaPeak decode_arena_peak(View first,View second,std::uint32_t expected_capacity);
bool arena_peak_progress(const ArenaPeak& previous,const ArenaPeak& next);
std::string arena_peak_json(const ArenaPeak&);
struct ArenaHighwaterRequest {
    ArenaReview review;
    Sha256 payload_hash{};
    Bytes payload_record;
    bool integer_context_reviewed=false;
    bool mailbox=false;
};
struct ArenaHighwaterInstall {
    Transaction transaction;
    Sha256 original{};
    std::uint32_t state_va{},payload_entry{};
    std::vector<std::uint32_t> stores;
    std::size_t unclassified_cursor_references{};
    std::uint32_t mailbox_va{};
};
// Reviewed exact store hooks; does not prove all writers or capacity
// ownership. No file output/deployment; caller retains receipt/journal.
std::vector<Component> arena_highwater_components(const ArenaHighwaterRequest&);
ArenaHighwaterInstall install_arena_highwater(const Xbe& workspace,View receipt,
    const ArenaHighwaterRequest&,const Limits& limits={},std::stop_token stop={});
}
