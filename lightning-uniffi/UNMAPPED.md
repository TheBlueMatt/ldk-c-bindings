# Unmapped API

The public LDK API which the uniffi bindings do not expose (58 items), and why. This file is
written by the bindings generator alongside the generated sources; do not edit it by hand.

Not listed: API which LDK itself marks as not exported to bindings, and trait implementations.
Lifetime-bound builders do not appear as types of their own where their methods are folded into
the methods returning them (only those of their methods which could not be are listed).

## `lightning::blinded_path::payment`

- `ForwardNode`: its generic parameters cannot all be resolved to mapped types
- `ForwardTlvsInfo`: it is generic, or another type of the same name is already mapped

## `lightning::chain`

- `BlockLocator.previous_blocks`: field type `[Option<BlockHash>; ANTI_REORG_DELAY as usize * 2]` has no mapping
- `Listen::block_connected`: is a provided method which stays hidden: implementations (foreign ones included) use the native default

## `lightning::chain::chainmonitor`

- `ChainMonitor::process_pending_events_async`: is `async` (or `unsafe`, `extern` or variadic)
- `Persist::get_and_clear_completed_updates`: is a provided method which stays hidden: implementations (foreign ones included) use the native default

## `lightning::chain::channelmonitor`

- `ChannelMonitor::process_pending_events_async`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::ln::channelmanager`

- `ChannelManager::get_payment_preimage_decrypt_metadata`: argument `payment_metadata: Option<&mut [u8]>` has no mapping
- `ChannelManager::process_pending_events_async`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::ln::funding`

- `AsyncFundingBuilder`: its generic parameters cannot all be resolved to mapped types
- `FundingBuilder::with_coin_selection_source`: its generic parameters `W: CoinSelectionSource + MaybeSend` cannot be resolved
- `FundingTemplate::rbf_prior_contribution`: is `async` (or `unsafe`, `extern` or variadic)
- `FundingTemplate::splice_in`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::ln::script`

- `ShutdownScript::new_op_return`: its generic parameters `T: AsRef<PushBytes>` cannot be resolved

## `lightning::offers::flow`

- `OffersMessageFlow::with_async_payments_offers_cache`: consumes `self`, which cannot be taken out of its wrapper

## `lightning::offers::merkle`

- `sign_message`: its generic parameters `F, T` cannot be resolved

## `lightning::offers::offer`

- `OfferWithExplicitMetadataBuilder`: it borrows from another object through its field `secp_ctx: Option<&'a Secp256k1<secp256k1::All>>`, which is neither a plain reference nor a lock guard

## `lightning::offers::payer_proof`

- `PaidBolt12Invoice::prove_payer`: return type `Result<PayerProofBuilder<ExplicitSigningPubkey>, PayerProofError>` has no mapping
- `PaidBolt12Invoice::prove_payer_derived`: return type `Result<PayerProofBuilder<DerivedSigningPubkey>, PayerProofError>` has no mapping
- `PayerProofBuilder`: its generic parameters cannot all be resolved to mapped types

## `lightning::onion_message::dns_resolution`

- `DNSResolverMessageHandler::provided_node_features`: is a provided method which stays hidden: implementations (foreign ones included) use the native default
- `DNSResolverMessageHandler::release_pending_messages`: is a provided method which stays hidden: implementations (foreign ones included) use the native default
- `DNSSECProof.name`: field type `Name` has no mapping
- `DNSSECQuery.0`: field type `Name` has no mapping

## `lightning::onion_message::messenger`

- `OnionMessenger::process_pending_events_async`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::routing::router`

- `BlindedPathCandidate`: it borrows from another object, and has no `&self` methods for a view of it to offer
- `CandidateRouteHop`: it borrows from other objects (it has lifetime parameters), and its variants' fields cannot all be mirrored
- `FirstHopCandidate`: it borrows from another object, and has no `&self` methods for a view of it to offer
- `OneHopBlindedPathCandidate`: it borrows from another object, and has no `&self` methods for a view of it to offer
- `PrivateHopCandidate`: it borrows from another object, and has no `&self` methods for a view of it to offer
- `PublicHopCandidate`: it borrows from another object through its field `info: DirectedChannelInfo<'a>`, which is neither a plain reference nor a lock guard
- `Router::find_route_with_id`: is a provided method which stays hidden: implementations (foreign ones included) use the native default
- `ScorerAccountingForInFlightHtlcs`: it borrows from another object and is generic over types as well, which neither views nor clones of a guard's target cover
- `find_route`: its generic parameters `L: Logger, GL: Logger, S: ScoreLookUp` cannot be resolved

## `lightning::routing::scoring`

- `CombinedScorer::local_only_scorer`: return type `&ProbabilisticScorer<G, L>` has no mapping
- `CombinedScorer::merge`: takes `&mut self` on an object which is only held behind an `Arc`
- `CombinedScorer::new`: argument `local_scorer: ProbabilisticScorer<G, L>` has no mapping
- `CombinedScorer::scorer`: return type `&ProbabilisticScorer<G, L>` has no mapping
- `CombinedScorer::set_scores`: takes `&mut self` on an object which is only held behind an `Arc`
- `LockableScore`: it is generic, or another type of the same name is already mapped
- `MultiThreadedLockableScore`: its generic parameters cannot all be resolved to mapped types
- `MultiThreadedScoreLockRead`: it borrows from another object and is generic over types as well, which neither views nor clones of a guard's target cover
- `MultiThreadedScoreLockWrite`: it borrows from another object and is generic over types as well, which neither views nor clones of a guard's target cover
- `Score`: its method `channel_penalty_msat` cannot be mapped: `fn channel_penalty_msat (&self, candidate: &CandidateRouteHop, usage: ChannelUsage, score_params: &ProbabilisticScoringFeeParameters) -> u64`
- `ScoreLookUp`: its method `channel_penalty_msat` cannot be mapped: `fn channel_penalty_msat (&self, candidate: &CandidateRouteHop, usage: ChannelUsage, score_params: &ProbabilisticScoringFeeParameters) -> u64`
- `WriteableScore`: it is generic, or another type of the same name is already mapped

## `lightning::util::persist`

- `KVStoreSyncWrapper.0`: field type `K` has no mapping
- `PaginatedKVStoreSyncWrapper`: its generic parameters cannot all be resolved to mapped types
- `migrate_kv_store_data_async`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::util::wakers`

- `Sleeper::from_futures`: its generic parameters `I: IntoIterator<Item = Future>` cannot be resolved
- `Sleeper::new`: argument `futures: Vec<Future>` has no mapping

## `lightning_background_processor`

- `process_events_async`: is `async` (or `unsafe`, `extern` or variadic)
- `process_events_async_with_kv_store_sync`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning_invoice`

- `Bolt11ParseError::DescriptionDecodeError`: cannot be constructed: field `string::FromUtf8Error` has no (two-way) mapping
- `Bolt11ParseError::InvalidSliceLength`: cannot be constructed: field `&'static str` has no (two-way) mapping
- `Bolt11ParseError::ParseAmountError`: cannot be constructed: field `ParseIntError` has no (two-way) mapping
- `RawBolt11Invoice.hrp`: field type `RawHrp` has no mapping
- `RawDataPart.tagged_fields`: field type `Vec<RawTaggedField>` has no mapping
