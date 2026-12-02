/// Single use payment script for a Ranvier agent.
///
/// The agent holds no direct custody. The script calls into the audited payment
/// vault module, which validates the capability policy and moves the funds to the
/// approved recipient inside the module boundary. The script receives only an
/// execution receipt, so a compromised agent cannot redirect the transfer after
/// the policy check.
script {
    use aptos_framework::aptos_coin::AptosCoin;
    use ranvier::payment_vault;

    entry fun agent_pay(
        agent: &signer,
        vault_owner: address,
        capability_id: u64,
        nonce: u64,
        recipient: address,
        amount: u64,
        statement_digest: vector<u8>,
    ) {
        payment_vault::execute_payment<AptosCoin>(
            agent,
            vault_owner,
            capability_id,
            nonce,
            recipient,
            amount,
            statement_digest,
        );
    }
}
