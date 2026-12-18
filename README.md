# Arca

Arca is an Ark protocol for [Sequentia](https://github.com/ConcatenaLabs/Sequentia),
a Bitcoin sidechain for asset tokenization and disintermediated exchanges. An
operator commits many users' balances to one on-chain output, a batch, whose
covenant tree of introspection scripts pins every child output. Each user holds a
leaf of that tree (a VTXO while off-chain), pays and receives off-chain with the
operator's co-signature, and can always leave unilaterally by publishing the path
from the batch to their leaf and claiming it after the exit delay. A batch carries
one asset, and every asset issued on Sequentia can have batches of its own.

A batch expires 28 days after its round, and after a public notice the operator
may then sweep what is left in it, so a holder moves each leaf into a new batch
before then: a refresh. A holder who stays away does not lose the coin to the
sweep: once its batch is released, the operator, and every watchtower the holder's
wallet deposited the coin with, bring it on the chain under the holder's own key,
and the wallet boards it back when it returns. A coin a sweep takes all the same
is not the operator's to keep: its server owes it back, less the late-refresh fee,
and repays it as a new leaf once the holder's wallet claims it. The holder submits a participation once, naming the leaves
it gives up and the leaves it wants, and the operator runs it in the next round
without the holder online. The operator takes a leaf in a participation only up to
its exit deadline, three days before its batch's expiry, and a refresh is free in
the two days before that deadline. Once the round is final the holder hands over a
forfeit of each old leaf, bound to that round, and receives the preimage that
completes its new leaves; it has a day to do so, after which the participation
expires and the old leaves are the holder's again. Finally the holder signs a
release of the lowest node above each old leaf, naming the new round's connector
asset, so that the operator can reclaim the node before the batch expires. Forfeit
and release alike are void if the new round leaves the chain: neither can be used
without an asset that only that round can issue. A coin resting on a round, a
leaf of it or a coin paid out of one, is as final as that round: while the round
is out of the chain the coin is worth nothing, and it is good again if the round
returns.

The operator's server watches the chain for what follows. A holder who brings a
leaf it gave up back on-chain is answered, before the leaf's exit delay runs out,
by that leaf's forfeit or by the checkpoint and reassignment it signed. A board
given up in a round comes back to the operator by its forfeit; an expired batch
is released, every live coin of it brought on the chain under its holder's key,
and, after the notice, what is left swept; a node every owner has released is
reclaimed before the batch expires. An offboard is paid to its destination once
its owner hands over its forfeit, and reclaimed by the operator after a delay if
the owner never does. Everything it publishes is broadcast again unchanged after
any rollback, an anchor-driven one included.

This repository is a fork of [Bark](https://gitlab.com/ark-bitcoin/bark), the Ark
implementation by Second, taken at its `0.7.1` release with the full upstream
history. Bark's tags (`bark-0.7.1`, `lib-0.7.1`, `server-0.7.1`) mark the fork
point. Bark's MIT licence and its copyright notice are kept in [LICENSE](LICENSE).

## Crates

The crates keep the directory and library names they have upstream, so code taken
from Bark applies with few edits; only the package names carry the `arca-` prefix.

| Directory | Package | Library | What it holds |
|---|---|---|---|
| `lib/` | `arca-lib` | `ark` | Protocol primitives: the VTXO type and its encoding, policies and clauses, the transaction tree, arkoor, board, offboard, forfeits, attestations, fees |
| `bitcoin-ext/` | `arca-bitcoin-ext` | `bitcoin_ext` | Height and delta types, fee and dust helpers, node RPC extension traits |
| `bark/` | `arca-wallet` | `bark` | The client wallet library: Bark's wallet for Bitcoin arks (rounds, arkoor, board and offboard, exits, Lightning, persistence), and the Arca wallet on Sequentia (`bark::arca`, the `arca` feature): its chain source, its SQLite store, its keys, its client of the Arca server, every operation of the `arca` command line, and those operations by name with JSON arguments and answers for a program that embeds the library (`bark::arca::command`: the browser build, a mobile app's core) |
| `bark-cli/` | `arca-cli` | `bark_cli` | The `arca` command-line wallet, dual-chain: Arca coins on Sequentia, and Bitcoin arks through Bark's `bark` wallet and `barkd` daemon ([bark-cli/README.md](bark-cli/README.md)) |
| `bark-json/`, `bark-rest/`, `bark-rest-client/` | `arca-json`, `arca-rest`, `arca-rest-client` | `bark_json`, `bark_rest`, `bark_rest_client` | JSON types, the daemon's REST server ([bark-rest/README.md](bark-rest/README.md)) and its generated client |
| `bark-common/`, `bark-runtime/` | `arca-common`, `arca-runtime` | `bark_common`, `bark_runtime` | Helpers shared by the wallet and the server; the async runtime abstraction |
| `server/` | `arca-server` | `server` | The operator's server on Sequentia: its state in PostgreSQL, the finality service, the on-chain wallet on the Sequentia Wallet Kit, the nursery, boards, transfer co-signing, rounds with their participations, published trees, forfeits and releases, the watcher that acts on the chain for the operator (answers to stale exits, claims, the release and sweep of expired batches, reclaims, offboards), the Lightning gateway's nodes (one SeqLN node per asset served over Lightning, one Lightning node on Bitcoin), and the JSON interface (`arcad`), the signer holding the operator key (`arca-signer`), and the keeper that holds the signer's record's heads on another machine (`arca-keeper`) ([server/README.md](server/README.md)) |
| `server-rpc/` | `arca-server-rpc` | `server_rpc` | The gRPC protocol of Bark's server, which the Bark wallet speaks |
| `sequentia-ext/` | `arca-sequentia-ext` | `sequentia_ext` | Sequentia chain types (anchored block headers, issuances with a denomination, asset-tagged amounts), a JSON-RPC client for `sequentiad`, and a regtest harness ([sequentia-ext/README.md](sequentia-ext/README.md)) |
| `covenant/` | `arca-covenant` | `arca_covenant` | Arca's covenant scripts on Sequentia: the tree node, the sweep behind the token, the clock, the leaf (`vtxo-1`; `vtxo-2`, whose collaborative path is the Simplicity program `arca/collab-2`, which also binds the coin's index and the inputs its signers name; `htlc-1`, whose exit is a hash-locked pair; `order-3`, a resting order the operator fills with its maker offline, under a Simplicity fill program that refuses an annex, `order-2` being the same without that rule; `landing-2`, the leaf of a supervised asset, whose exit pays only the owner's own key, where a freeze binds, at the output of its own index so two exits never share one, `landing-1` being the same at output 0 for the coins built under it; and `channel-1`, a leaf with a balance for each of owner and operator, replaced at once by a newer state both sign and settled after the exit delay), the entry, the forfeit, the checkpoint, with their messages, witnesses, encodings and the client's checks on a round; the leaf record, its id and its validation; the tree builder and the unroll; the accumulator batch, from which one owner leaves in one transaction under a Simplicity program; the board, the forfeit and its connector asset, the release and the reclaim, the offboard, and the transactions that spend a leaf off the tree; SeqDEX's fill covenant, the on-chain order a round fills; the in-tree fill of a resting order and the records of the coins it makes; and the claim key a claim tree's leaf is owned by, with the distribution that pays many holders in one round ([covenant/README.md](covenant/README.md)) |
| `consensus/` | `arca-consensus` | `arca_consensus` | Script verification under Sequentia's consensus rules for tests, through the node's own interpreter ([consensus/README.md](consensus/README.md)) |
| `wallet-wasm/` | `arca-wallet-wasm` | `arca_wallet_wasm` | The Arca wallet built for a browser's dedicated worker: the same library, with the worker's HTTP, its pause, and SQLite on the browser's private file system (a separate workspace) ([wallet-wasm/README.md](wallet-wasm/README.md)) |
| `bark-wasm/` | `arca-bark-wasm` | `arca_bark_wasm` | Bark's wallet for Bitcoin arks built for a browser's dedicated worker: commands by name over IndexedDB, gRPC-web and Esplora, boarding from the page's own Bitcoin key (a separate workspace) ([bark-wasm/README.md](bark-wasm/README.md)) |
| `bip321/` | `bip321` | `bip321` | Payment URI parser |
| `fuzz/` | `arca-fuzz` | | Fuzz targets for the decoders (a separate workspace) |

[doc/operator-procedure.md](doc/operator-procedure.md) is the procedure an operator that holds other people's
coins follows: how it is made, what is never done, how its storage is kept and restored, and what its holders
are told.
[doc/operator-bundle.md](doc/operator-bundle.md) sets up a whole operator on one machine, on both chains (the
Sequentia and Bitcoin nodes, `arcad` and its signer, a Bitcoin ark, and a Lightning gateway on each chain), with
the installer in [contrib/operator-bundle/](contrib/operator-bundle/), and connects it to another operator.

## Building and testing

You need a stable Rust toolchain. The full workspace is large, so build and test
the crate you are changing rather than `--workspace` unless a change crosses
crates.

`arca-lib`'s unit tests check every transaction they build for consensus
validity through `bitcoinkernel`, which compiles Bitcoin Core's kernel with
CMake and needs Boost headers with a CMake package config (Debian and Ubuntu:
`apt install cmake libboost-dev`). On a machine without `libboost-dev`, a
directory holding `lib/cmake/Boost-<version>/BoostConfig.cmake` that defines
`Boost::headers`, named in `CMAKE_PREFIX_PATH`, is enough.

    cargo build -p arca-lib
    cargo test -p arca-lib --lib

The Bark wallet crates (`arca-wallet`, `arca-cli`, `arca-rest`) compile Bark's
gRPC protocol (`arca-server-rpc`) and also need `protoc` on `PATH`
(`apt install protobuf-compiler`) or named by `PROTOC`.

The [justfile](justfile) holds the remaining recipes (`just check`, `just unit`).

`arca-consensus` links the Sequentia node's consensus library, which the tests of
`arca-covenant` verify through as well, and the tests of all three crates run
`sequentiad` on a regtest chain: set
`SEQUENTIA_DIR` to a node checkout with that library built and `SEQUENTIAD_EXEC`
to a node binary, as [consensus/README.md](consensus/README.md) describes. Unit
tests that build a Sequentia transaction verify it through `arca-consensus`;
consensus-critical negative cases are also forced into a block on a regtest node
(`generateblock`, with `-par=1` so the node checks scripts inline and reports
the specific script error rather than only `block-validation-failed`).

    cargo test -p arca-consensus -p arca-sequentia-ext -p arca-covenant

The server's tests also need a PostgreSQL server, named by `ARCA_TEST_POSTGRES`
([server/README.md](server/README.md)). The `arca-cli` scenario tests need the
same prerequisites plus the `arca-signer` and `arca-keeper` binaries built first
([bark-cli/README.md](bark-cli/README.md)).

[regtest/](regtest/README.md) is the regtest suite: Python tests that build every
Arca script independently of the Rust code and spend it on a Sequentia regtest
chain, with each negative case forced into a block. It exports the golden
vectors (`regtest/vectors/arca.json`) that the Rust builders must reproduce byte
for byte. A script change starts in `regtest/arklib3.py` (or the relevant script
module under `regtest/`): run the suite, regenerate the vectors with
`regtest/vectors.py`, and commit the result alongside the Rust change. Changes
to the leaf record format follow the same flow through `regtest/records.py` and
`regtest/vectors/records.json`. The suite needs a node binary and a node source
tree:

    SEQUENTIAD_EXEC=/path/to/sequentiad SEQUENTIA_DIR=/path/to/Sequentia regtest/run

Continuous integration on GitHub Actions runs on every pull request and on every
push to `master`: [lib.yml](.github/workflows/lib.yml) builds `arca-lib` and runs
its unit tests, and [node.yml](.github/workflows/node.yml) runs `arca-consensus`,
`arca-sequentia-ext` and `arca-covenant`, checks that the golden vectors
regenerate, and runs the regtest suite, all against the newest node build.
[server.yml](.github/workflows/server.yml) runs the server's tests, the
end-to-end ones with the signer process and the minimal client included,
against a PostgreSQL service and the newest node build.
[client.yml](.github/workflows/client.yml) runs the `arca` wallet's
library tests, its scenarios, and its orders and fills against a whole
server, the same PostgreSQL service and the newest node build, and starts the
server kept running for browser wallets (`tests/arca_operator_for_browsers.rs`),
drives it through its control address and tells it to stop.
[covenant.yml](.github/workflows/covenant.yml) checks that `arca-covenant`
builds with the Rust version the Sequentia Wallet Kit pins, which is the
`rust-version` in `covenant/Cargo.toml`.
[wallet-wasm.yml](.github/workflows/wallet-wasm.yml) builds the wallet for a
browser (`wallet-wasm/`, its own workspace and lockfile) for
`wasm32-unknown-unknown`.
[bark-wasm.yml](.github/workflows/bark-wasm.yml) builds the Bitcoin ark wallet
for a browser (`bark-wasm/`, its own workspace and lockfile) for
`wasm32-unknown-unknown` and runs its command set's tests.
[lightning.yml](.github/workflows/lightning.yml) builds SeqLN at the commit it
pins and runs the server's Lightning tests and the wallet's Lightning
scenario against SeqLN nodes on the chain SeqLN's `sequentia-regtest` network
assumes, with Bitcoin Core for the operator's Lightning node on Bitcoin.

## Design and repository conventions

### Sequentia design rules

Arca runs on Sequentia, and the chain's design rules govern this codebase:

- **Bitcoin anchoring is supreme.** Sequentia reorganises whenever its Bitcoin
  anchor does, with no depth limit. Nothing here resists that. A transaction is
  final when its block is certified and that block's anchor is buried as deep as
  the operator publishes (0 Bitcoin blocks by default, with no floor on any
  chain). It is never final beyond Bitcoin: a Bitcoin reorganisation still
  undoes it.
- **Time-based locks.** Expiry and exit delays are median-time locks
  (`OP_CHECKLOCKTIMEVERIFY` and `OP_CHECKSEQUENCEVERIFY` in 512-second units),
  not block counts: a height-based expiry slips after an anchor rollback.
- **No privileged asset.** Every asset can have batches. Fees are paid in an
  accepted asset, default to the asset being moved, and never fall back to the
  Sequence token (SEQ). Fee rates are in the fee asset's own units per vbyte,
  never "sat/vB". Never assume an asset stays accepted for fees.
- **Transparent by default.** Outputs are explicit; confidentiality is the
  holder's choice per transfer. Code that works only on the confidential path is
  a bug.
- **Native BTC, not pegged.** Bitcoin on Sequentia is native bitcoin on the
  parent chain; SBTC is a narrow opt-in. Wallets built on this code are
  dual-chain.
- **Terminology.** The network is Sequentia; the token is the Sequence token
  (SEQ). An exchange on it is disintermediated.

### Workspace boundaries and pins

- **Package vs. library names.** Package names carry the `arca-` prefix while
  directory and library names stay Bark's (`lib/` is package `arca-lib`, library
  `ark`). Because sources `use` library names, renaming a library rewrites
  imports across the workspace and breaks upstream patches: rename packages,
  never libraries.
- **Single `elements` and SWK pin.** Sequentia's transaction and block types
  come from `arca-sequentia-ext`, which re-exports the `rust-elements` vendored
  by SWK with its `sequentia` feature (pinned in the root `Cargo.toml`). Do not
  depend on upstream `elements` directly: its encoding of issuances and block
  headers differs from Sequentia's. Because `lwk_signer` and `lwk_common` refer
  to `elements` and each other by version, `[patch.crates-io]` in the root
  `Cargo.toml` points them at the same revisions so the workspace has one
  `elements`; move a pin in both `[workspace.dependencies]` and
  `[patch.crates-io]` together.
- **Covenant crate boundary.** All Arca script, witness, record, and round
  validation code lives in `arca-covenant` (`covenant/`). Neither `arca-server`
  nor `bark::arca` (`arca-wallet`) builds scripts of its own; when either needs
  something `arca-covenant` does not expose, add it to `arca-covenant` with a
  test. `arca-covenant` depends only on `elements`, `thiserror`, and (behind the
  default `json` feature) `serde` and `serde_json`, so wallets can embed it
  without `arca-lib`, and stays within its `rust-version` (`1.85` in
  `covenant/Cargo.toml`) for the Sequentia Wallet Kit.

### Upstream Bark and code style

- Bark's other tags and branches live on GitLab
  (`git fetch https://gitlab.com/ark-bitcoin/bark.git 'refs/tags/*:refs/tags/*'`).
- Keep upstream history recognisable: one commit per logical change, never
  squash or rewrite upstream history, and never push upstream branches here.
- Treat upstream as a source of individually reviewed patches rather than a
  branch to merge; cherry-pick fixes with `git cherry-pick -x` so commits record
  their origin.
- Bark's MIT licence and copyright line stay in [LICENSE](LICENSE), with
  ConcatenaLabs's beneath it.
- Code style follows Bark's conventions (tabs,
  [CONTRIBUTING/STYLE.md](CONTRIBUTING/STYLE.md)). Continuous integration runs
  on GitHub Actions (`.github/workflows/`) rather than upstream's GitLab
  pipelines or Nix workflow.

## Security

See [SECURITY.md](SECURITY.md).

## Licence

MIT, see [LICENSE](LICENSE).
