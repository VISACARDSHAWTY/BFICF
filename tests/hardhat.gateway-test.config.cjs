module.exports = {
    networks: {
        hardhat: {
            type: "edr-simulated",
            chainId: 31337,
            hardfork: "cancun",
            initialBaseFeePerGas: 0
        }
    }
};