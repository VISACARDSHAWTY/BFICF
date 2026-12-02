const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");

const projectRoot = path.join(__dirname, "../..");
const deploymentPath = path.join(
  projectRoot,
  "contracts/deployments/besu.json"
);

const deployment = JSON.parse(fs.readFileSync(deploymentPath, "utf8"));

const rpcUrl = process.env.RPC_URL || "http://127.0.0.1:8549";
const keyPath = path.join(projectRoot, "chain/nodes/secauth/key");

let privateKey = fs.readFileSync(keyPath, "utf8").trim();
if (!privateKey.startsWith("0x")) privateKey = "0x" + privateKey;

const provider = new ethers.JsonRpcProvider(rpcUrl);
const wallet = new ethers.Wallet(privateKey, provider);

const domainRegistryAddress =
  deployment.contracts.domainRegistry ||
  deployment.contracts.DomainRegistry;

const deviceRecoveryAddress =
  deployment.contracts.deviceRecovery ||
  deployment.contracts.DeviceRecovery;

if (!domainRegistryAddress || !deviceRecoveryAddress) {
  console.log("Contract names in deployment file:");
  console.log(Object.keys(deployment.contracts));
  throw new Error(
    "Could not find DomainRegistry or DeviceRecovery addresses in deployment JSON."
  );
}

const domainRegistry = new ethers.Contract(
  domainRegistryAddress,
  [
    "function setCorrelator(address correlator, bool active) external"
  ],
  wallet
);

const deviceRecovery = new ethers.Contract(
  deviceRecoveryAddress,
  [
    "function setVerifier(address verifier) external"
  ],
  wallet
);

async function main() {
  console.log("SECAUTH account:", wallet.address);
  console.log("Updating existing contracts on:", rpcUrl);

  console.log("Setting CORRELATOR...");
  const tx1 = await domainRegistry.setCorrelator(
    "0x3664F95daF5Dc4327212Ba05A775FFAaE5a214eA",
    true
  );
  console.log("Transaction:", tx1.hash);
  await tx1.wait();
  console.log("CORRELATOR updated.");

  console.log("Setting RECOVERY_VERIFIER...");
  const tx2 = await deviceRecovery.setVerifier(
    "0x8293D6Adbc6e3344b32d824D04a45edFBEC3aF07"
  );
  console.log("Transaction:", tx2.hash);
  await tx2.wait();
  console.log("RECOVERY_VERIFIER updated.");

  deployment.accounts.correlator =
    "0x3664F95daF5Dc4327212Ba05A775FFAaE5a214eA";

  deployment.accounts.recoveryVerifier =
    "0x8293D6Adbc6e3344b32d824D04a45edFBEC3aF07";

  fs.writeFileSync(
    deploymentPath,
    JSON.stringify(deployment, null, 2) + "\n"
  );

  console.log("Deployment JSON updated.");
  console.log("Both existing contracts are updated.");
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});