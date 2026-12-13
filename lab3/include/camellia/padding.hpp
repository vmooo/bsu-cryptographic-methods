#pragma once

#include "camellia/camellia.hpp"

#include <span>

namespace camellia {

/// Appends one of the four required padding schemes.  The message is always
/// extended by 1..kBlockSize bytes, including when its length is already a
/// multiple of the block size.
///
/// @throws Error(ErrorCode::invalid_padding) if `padding == Padding::none`.
Bytes pad(std::span<const std::uint8_t> data, Padding padding, const RandomFiller& filler);

/// Removes and validates padding.  The input length must be a positive
/// multiple of kBlockSize.
///
/// @throws Error(ErrorCode::padding_error) for malformed padding.
Bytes unpad(std::span<const std::uint8_t> data, Padding padding);

}  // namespace camellia
