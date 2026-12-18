#include "wallet2.h"

#include "cryptonote_config.h"
#include "xgtx_post_quantum/consensus.h"

namespace tools {

wallet2::transparent_pq_balance wallet2::get_transparent_pq_balance(
    uint32_t account_index, bool strict) const
{
  transparent_pq_balance result;
  constexpr size_t commitment_size = 38;
  for (const auto& td : m_transfers)
  {
    if (td.amount() > m_ignore_outputs_above || td.amount() < m_ignore_outputs_below ||
        td.m_subaddr_index.major != account_index || is_spent(td, strict) || td.m_frozen)
      continue;
    if (td.m_tx.version < XGTX_PQ_TRANSACTION_VERSION)
    {
      result.legacy += td.amount();
      continue;
    }
    bool canonical_layout =
        td.m_tx.vout.size() <= CRYPTONOTE_MAX_TX_SIZE / commitment_size &&
        td.m_tx.pq_output_commitments.size() == td.m_tx.vout.size() * commitment_size &&
        td.m_internal_output_index < td.m_tx.vout.size();
    if (canonical_layout)
    {
      const auto begin = td.m_tx.pq_output_commitments.begin() +
          td.m_internal_output_index * commitment_size;
      try
      {
        (void)xgtx_post_quantum::parse_output_commitment(
            std::vector<uint8_t>(begin, begin + commitment_size));
      }
      catch (...)
      {
        canonical_layout = false;
      }
    }
    if (canonical_layout)
      result.protected_amount += td.amount();
    else
      result.unclassified += td.amount();
  }
  return result;
}

} // namespace tools
