// Copyright (c) 2014-2024, The Monero Project
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

#include "hardforks.h"
#include "cryptonote_config.h"
#include "xgtx_exchange/activation_policy.hpp"

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "blockchain.hardforks"

const hardfork_t mainnet_hard_forks[] = {
  // xXGAME-TIMEXx initial protocol version from the start of the blockchain.
  // Future protocol upgrades will be added deliberately after testing.
  { XGTX_INITIAL_PROTOCOL_VERSION, 0, 0, 0 },
#ifdef XGTX_PUBLIC_EXCHANGE_CANDIDATE
  // Native block index700 == exchange block count701.
  { xgtx_exchange::public_protocol_version, xgtx_exchange::public_activation_index, 0, 1792101600 },
#endif
};
const size_t num_mainnet_hard_forks = sizeof(mainnet_hard_forks) / sizeof(mainnet_hard_forks[0]);
const uint64_t mainnet_hard_fork_version_1_till = 0;

const hardfork_t testnet_hard_forks[] = {
  // xXGAME-TIMEXx initial testnet protocol version from the start.
  // HF17 is public on testnet only after the version-15 genesis boundary.
  // Mainnet and stagenet schedules remain unchanged.
  { XGTX_INITIAL_PROTOCOL_VERSION, 0, 0, 0 },
  // HardFork::add_fork requires each scheduled entry's timestamp to increase.
  // Use the earliest non-genesis timestamp so this height-gated testnet fork
  // is loaded without introducing a wall-clock activation dependency.
  { HF_VERSION_XGTX_POST_QUANTUM, XGTX_PQ_TESTNET_BETA_ACTIVATION_HEIGHT, 0, 1 },
};
const size_t num_testnet_hard_forks = sizeof(testnet_hard_forks) / sizeof(testnet_hard_forks[0]);
const uint64_t testnet_hard_fork_version_1_till = 0;

const hardfork_t stagenet_hard_forks[] = {
  // xXGAME-TIMEXx initial stagenet protocol version from the start.
  // Future stagenet upgrades will be added deliberately for testing.
  { XGTX_INITIAL_PROTOCOL_VERSION, 0, 0, 0 },
};
const size_t num_stagenet_hard_forks = sizeof(stagenet_hard_forks) / sizeof(stagenet_hard_forks[0]);
