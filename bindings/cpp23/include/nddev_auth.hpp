// Deprecated in 0.4.0; planned removal in 1.0.0. Use oxi_auth_verify.hpp.
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "nddev_auth.h"
#include "oxi_auth_verify.hpp"

namespace nddev::auth::v1 {

using ::oxi::auth::verify::Failure;
using ::oxi::auth::verify::Status;
using ::oxi::auth::verify::Verifier;
using ::oxi::auth::verify::abi_version;

}  // namespace nddev::auth::v1
