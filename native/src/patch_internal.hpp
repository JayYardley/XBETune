#pragma once
#include "xbt/patch.hpp"
namespace xbt::detail {
// Only immediate_experiment may select executable sections, after validation.
Transaction apply_transaction(const Xbe&,const Sha256&,std::span<const Recipe>,
                              bool code,std::stop_token);
}
