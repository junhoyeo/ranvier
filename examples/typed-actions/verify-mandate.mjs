// SPDX-License-Identifier: AGPL-3.0-or-later
// Stdin only: the recovered address and digest are public; never echo the signature.
import { TypedDataEncoder, verifyTypedData, Interface, JsonRpcProvider } from "ethers";

try {
  const { typedData, signature, deployment } = JSON.parse(await new Response(process.stdin).text());
  const { domain, message, types } = typedData;
  const schema = { Mandate: types.Mandate };
  const digest = TypedDataEncoder.hash(domain, schema, message);
  const recovered = verifyTypedData(domain, schema, message, signature).toLowerCase();
  if (typedData.primaryType !== "Mandate" || recovered !== message.owner) throw Error();
  const result = { digest, recovered };

  // Only the segregated, loopback Anvil operator relays a previously consumed grant.
  if (deployment) {
    const { rpc, market, operator, lookupOnly = false } = deployment;
    if (typeof lookupOnly !== "boolean") throw Error();
    if (!/^http:\/\/127\.0\.0\.1:[0-9]{1,5}$/.test(rpc) || message.action !== "Grant") throw Error();
    const provider = new JsonRpcProvider(rpc);
    try {
      if (
        (await provider.getNetwork()).chainId !== 31337n ||
        !/^anvil\//i.test(await provider.send("web3_clientVersion", []))
      )
        throw Error();
      const api = new Interface([
        "function authorize(uint64,uint64,uint64,uint64,uint64,bytes)",
        "event MandateAuthorized(uint64 indexed epoch,bytes32 indexed digest)",
      ]);
      const data = api.encodeFunctionData("authorize", [
        message.budgetUSDC,
        message.perTradeUSDC,
        message.slippageBps,
        message.expiresAt,
        message.nonce,
        signature,
      ]);
      let receipt;
      if (lookupOnly) {
        // A prior send may have succeeded before the worker persisted its hash.
        // Never request a signer or relay on the reconciliation path.
        const logs = await provider.getLogs({
          address: market,
          fromBlock: 0,
          toBlock: "latest",
          topics: api.encodeFilterTopics("MandateAuthorized", [BigInt(message.nonce) + 1n, digest]),
        });
        if (logs.length !== 1 || logs[0].removed) throw Error();
        const [log] = logs;
        const tx = await provider.getTransaction(log.transactionHash);
        if (
          !tx ||
          tx.blockHash !== log.blockHash ||
          tx.chainId !== 31337n ||
          tx.from.toLowerCase() !== operator.toLowerCase() ||
          tx.to?.toLowerCase() !== market ||
          tx.data !== data ||
          tx.value !== 0n
        )
          throw Error();
        receipt = await provider.getTransactionReceipt(log.transactionHash);
        if (
          receipt?.blockHash !== log.blockHash ||
          receipt.hash !== log.transactionHash ||
          receipt.logs[0]?.index !== log.index
        )
          throw Error();
      } else {
        const signer = await provider.getSigner(0);
        if ((await signer.getAddress()).toLowerCase() !== operator.toLowerCase()) throw Error();
        const tx = await signer.sendTransaction({ to: market, data, value: 0n });
        receipt = await tx.wait(1, 30000);
      }
      if (!receipt || receipt.status !== 1 || receipt.to?.toLowerCase() !== market) throw Error();
      if (receipt.logs.length !== 1 || receipt.logs[0].address.toLowerCase() !== market) throw Error();
      const event = api.parseLog(receipt.logs[0]);
      if (
        event?.name !== "MandateAuthorized" ||
        event.args.epoch !== BigInt(message.nonce) + 1n ||
        event.args.digest !== digest
      )
        throw Error();
      result.txHash = receipt.hash;
    } finally {
      provider.destroy();
    }
  }
  process.stdout.write(JSON.stringify(result));
} catch {
  process.exitCode = 1;
}
