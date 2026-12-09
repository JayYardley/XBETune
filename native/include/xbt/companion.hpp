#pragma once
#include "xbt/core.hpp"
namespace xbt {
// Wire compatibility with independently authored XBETune Companion v1.
// XBT1 validity bits: memory=1, clock=2, frame=4, kernel=8, bootstrap=16.
struct CompanionRecord {
    std::uint32_t sequence{},title_id{},valid{},uptime_ms{},physical_pages{},free_pages{},minimum_free_pages{},
        image_pages{},pool_pages{},stack_pages{},cache_pages{},frame_us{},kernel_build{},runtime_bytes{};
};
struct CompanionFrame {
    std::uint64_t session{};
    std::uint32_t sequence{},dropped{};
    std::optional<CompanionRecord> telemetry; // absent for ACK
};
CompanionRecord decode_companion_record(View);
CompanionFrame decode_companion_frame(View);
struct CompanionCapture {
    enum class Kind { launcher_snapshot,raw_frames,authenticated_telemetry };
    Kind kind{};
    Sha256 input_hash{};
    std::uint64_t session{};
    std::uint32_t dropped{};
    std::vector<CompanionRecord> records;
    std::size_t acknowledgements{};
};
CompanionCapture decode_companion_snapshot(View);
CompanionCapture decode_companion_capture(View);
// Independent expected session and title are mandatory. This verifies
// possession of the session key, not exact XBE/configuration identity,
// physical hardware, a fresh run, or proof that a game phase completed.
CompanionCapture decode_companion_authenticated(View packets,View key,std::uint64_t expected_session,
    std::uint32_t expected_title);
Bytes companion_authenticated_ack(View key,std::uint64_t session,std::uint32_t sequence);
std::string companion_capture_json(const CompanionCapture&);
}
