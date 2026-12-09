#pragma once
#include "xbt/device_request.hpp"
namespace xbt {
inline constexpr std::uint32_t device_record_bytes=80;
struct DeviceSnapshot {
    bool coherent=false,usable=false,pending=false;
    std::uint32_t faults{},started{},completed{};
    std::optional<std::uint32_t> result;
    std::vector<DisplayField> fields;
    std::optional<DisplayCost> budget;
    std::string reason;
};
DeviceSnapshot decode_device_record(View first,View second);
std::string device_record_json(const DeviceSnapshot&);
struct DeviceRecordRequest {
    SymbolScan symbols;
    Sha256 payload_hash{};
    Bytes payload_record;
    bool abi_reviewed=false,integer_context_reviewed=false,prefix_read_reviewed=false;
    bool mailbox=false;
    bool retained=false; // completed device publication without a prior request
};
struct DeviceHook {
    std::uint32_t call_va{},target{},wrapper_va{},state_va{},argc{},parameter_index{};
    Bytes redirect,code;
    std::uint32_t mailbox_va{};
};
struct DeviceRecordInstall {
    Transaction transaction;
    Sha256 original{};
    std::uint32_t payload_entry{};
    std::vector<DeviceHook> hooks;
};
std::vector<Component> device_record_components(const DeviceRecordRequest&);
DeviceRecordInstall install_device_recorder(const Xbe& workspace,View receipt,const DeviceRecordRequest&,
    const Limits& limits={},std::stop_token stop={});
}
