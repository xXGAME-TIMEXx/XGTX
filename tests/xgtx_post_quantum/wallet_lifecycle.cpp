#include <chrono>
#include <cstdlib>
#include <iostream>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_config.h"
#include "rpc/core_rpc_server_commands_defs.h"
#include "wallet/wallet2.h"

namespace
{
void stage(const char* value)
{
  std::cerr << "STAGE: " << value << std::endl;
}

bool mine(const std::string& daemon, const std::string& address, std::uint64_t blocks)
{
  epee::net_utils::http::http_simple_client client;
  cryptonote::COMMAND_RPC_GENERATEBLOCKS::request request{};
  cryptonote::COMMAND_RPC_GENERATEBLOCKS::response response{};
  request.amount_of_blocks = blocks;
  request.wallet_address = address;
  return client.set_server(daemon, boost::none) &&
      epee::net_utils::invoke_http_json_rpc("/json_rpc", "generateblocks", request,
          response, client, std::chrono::seconds(30)) &&
      response.status == CORE_RPC_STATUS_OK;
}

void refresh(tools::wallet2& wallet)
{
  std::uint64_t fetched = 0;
  bool received = false;
  bool ok = false;
  if (!wallet.refresh(true, fetched, received, ok) || !ok)
    throw std::runtime_error("wallet refresh failed");
}
}

int main(int argc, char** argv)
try
{
  if (argc == 2 && std::string(argv[1]) == "--generate-testnet-address")
  {
    cryptonote::account_base account;
    account.generate();
    std::cout << account.get_public_address_str(cryptonote::TESTNET) << '\n';
    return EXIT_SUCCESS;
  }
  if (argc != 3)
    throw std::runtime_error("usage: xgtx_pq_wallet_lifecycle <wallet-path> <daemon-host:port> | --generate-testnet-address");

  const std::string wallet_path = argv[1];
  const std::string daemon = argv[2];
  tools::wallet2 wallet(cryptonote::MAINNET, 1, true);
  wallet.generate(wallet_path, "");
  wallet.set_refresh_from_block_height(0);
  wallet.explicit_refresh_from_block_height(true);
  wallet.init(daemon);
  wallet.set_trusted_daemon(true);
  wallet.allow_mismatched_daemon_version(true);
  const std::string classic_address =
      wallet.get_account().get_public_address_str(cryptonote::MAINNET);
  wallet.create_transparent_pq_address();

  stage("mine initial rewards");
  if (!mine(daemon, classic_address, 80))
    throw std::runtime_error("initial mining failed");
  refresh(wallet);
  for (unsigned int attempt = 0;
       wallet.unlocked_balance(0, true) == 0 && attempt < 6; ++attempt)
  {
    if (!mine(daemon, classic_address, 40))
      throw std::runtime_error("unlock-window mining failed");
    refresh(wallet);
  }
  const std::uint64_t unlocked = wallet.unlocked_balance(0, true);
  if (unlocked == 0)
    throw std::runtime_error("mined balance did not unlock");

  stage("construct migration");
  cryptonote::tx_destination_entry destination{};
  destination.addr = wallet.get_account().get_keys().m_account_address;
  destination.amount = unlocked;
  std::vector<cryptonote::tx_destination_entry> destinations{destination};
  tools::wallet2::unique_index_container subtract_fee{0};
  auto migration = wallet.create_transactions_2(destinations, 15,
      tools::fee_priority::Default, {}, 0, {}, subtract_fee, nullptr, true);
  if (migration.empty() || migration.front().tx.version < XGTX_PQ_TRANSACTION_VERSION ||
      !migration.front().tx.pq_proofs.empty())
    throw std::runtime_error("migration transaction shape invalid");
  stage("commit migration");
  wallet.commit_tx(migration);
  stage("confirm migration");
  if (!mine(daemon, classic_address, 12))
    throw std::runtime_error("migration confirmation mining failed");
  refresh(wallet);
  const auto after_migration = wallet.get_transparent_pq_balance(0);
  if (after_migration.protected_amount == 0)
    throw std::runtime_error("wallet did not classify migrated output as protected");

  tools::wallet2::transfer_container transfers;
  wallet.get_transfers(transfers);
  for (std::size_t index = 0; index < transfers.size(); ++index)
    if (transfers[index].m_tx.version < XGTX_PQ_TRANSACTION_VERSION)
      wallet.freeze(index);

  stage("construct protected spend");
  destination.amount = after_migration.protected_amount;
  destinations.assign(1, destination);
  auto protected_spend = wallet.create_transactions_2(destinations, 15,
      tools::fee_priority::Default, {}, 0, {}, subtract_fee);
  if (protected_spend.empty() || protected_spend.front().tx.version < XGTX_PQ_TRANSACTION_VERSION ||
      protected_spend.front().tx.pq_proofs.empty())
    throw std::runtime_error("protected spend did not carry ML-DSA proofs");
  stage("commit protected spend");
  wallet.commit_tx(protected_spend);
  stage("confirm protected spend");
  if (!mine(daemon, classic_address, 2))
    throw std::runtime_error("protected spend confirmation mining failed");
  refresh(wallet);

  std::cout << "PASS: funded wallet, transparent migration, protected ML-DSA spend and confirmation\n";
  return EXIT_SUCCESS;
}
catch (const std::exception& error)
{
  std::cerr << "FAIL: " << error.what() << '\n';
  return EXIT_FAILURE;
}
