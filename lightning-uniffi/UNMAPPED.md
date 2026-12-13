# Unmapped API

The public LDK API which the uniffi bindings do not expose (47 items), and why. This file is
written by the bindings generator alongside the generated sources; do not edit it by hand.

Not listed: API which LDK itself marks as not exported to bindings, and trait implementations (other
than `AsRef` implementations, which map as accessor methods, where one could not be mapped).
Lifetime-bound builders do not appear as types of their own where their methods are folded into
the methods returning them (only those of their methods which could not be are listed).
The methods of generic structs which are mapped as one object per concrete instantiation are listed
under those objects' names (the struct's name followed by those of the type arguments).

## `lightning::blinded_path::payment`

- `ForwardNode`: its generic parameters cannot all be resolved to mapped types
- `ForwardTlvsInfo`: it is generic, or another type of the same name is already mapped

## `lightning::chain::chainmonitor`

- `ChainMonitor::process_pending_events_async`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::chain::channelmonitor`

- `ChannelMonitor::process_pending_events_async`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::ln::channelmanager`

- `ChannelManager::process_pending_events_async`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::ln::funding`

- `AsyncFundingBuilder`: its generic parameters cannot all be resolved to mapped types
- `FundingBuilder::with_coin_selection_source`: its generic parameters `W: CoinSelectionSource + MaybeSend` cannot be resolved
- `FundingTemplate::rbf_prior_contribution`: is `async` (or `unsafe`, `extern` or variadic)
- `FundingTemplate::splice_in`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::offers::merkle`

- `TaggedHash as AsRef<TaggedHash>`: the impl is reflexive: the accessor would return a copy of the object itself
- `sign_message`: its generic parameters `F, T` cannot be resolved

## `lightning::offers::offer`

- `CurrencyCode as AsRef<[u8]>`: its accessor would be named `as_bytes`, which another method of the object is already named
- `OfferWithExplicitMetadataBuilder`: it borrows from another object through its field `secp_ctx: Option<&'a Secp256k1<secp256k1::All>>`, which is neither a plain reference nor a lock guard

## `lightning::onion_message::messenger`

- `OnionMessenger::process_pending_events_async`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::routing::router`

- `BlindedPathCandidate`: it borrows from another object, and has no `&self` methods for a view of it to offer
- `CandidateRouteHop`: it borrows from other objects (it has lifetime parameters), and its variants' fields cannot all be mirrored
- `FirstHopCandidate`: it borrows from another object, and has no `&self` methods for a view of it to offer
- `OneHopBlindedPathCandidate`: it borrows from another object, and has no `&self` methods for a view of it to offer
- `PrivateHopCandidate`: it borrows from another object, and has no `&self` methods for a view of it to offer
- `PublicHopCandidate`: it borrows from another object through its field `info: DirectedChannelInfo<'a>`, which is neither a plain reference nor a lock guard
- `ScorerAccountingForInFlightHtlcs`: it borrows from another object, and has no `&self` methods for a view of it to offer
- `find_route`: its generic parameters `L: Logger, GL: Logger, S: ScoreLookUp` cannot be resolved

## `lightning::routing::scoring`

- `CombinedScorer::local_only_scorer`: return type `&ProbabilisticScorer<G, L>` has no mapping
- `CombinedScorer::new`: argument `local_scorer: ProbabilisticScorer<G, L>` has no mapping
- `CombinedScorer::scorer`: return type `&ProbabilisticScorer<G, L>` has no mapping
- `LockableScore`: it is generic, or another type of the same name is already mapped
- `MultiThreadedLockableScore`: its generic parameters cannot all be resolved to mapped types
- `MultiThreadedScoreLockRead`: it borrows from another object, and has no `&self` methods for a view of it to offer
- `MultiThreadedScoreLockWrite`: it borrows from another object, and has no `&self` methods for a view of it to offer
- `Score`: its method `channel_penalty_msat` cannot be mapped: `fn channel_penalty_msat (&self, candidate: &CandidateRouteHop, usage: ChannelUsage, score_params: &ProbabilisticScoringFeeParameters) -> u64`
- `ScoreLookUp`: its method `channel_penalty_msat` cannot be mapped: `fn channel_penalty_msat (&self, candidate: &CandidateRouteHop, usage: ChannelUsage, score_params: &ProbabilisticScoringFeeParameters) -> u64`
- `WriteableScore`: it is generic, or another type of the same name is already mapped

## `lightning::util::persist`

- `PaginatedKVStoreSyncWrapper`: its generic parameters cannot all be resolved to mapped types
- `migrate_kv_store_data_async`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::util::wakers`

- `Sleeper::from_futures`: its generic parameters `I: IntoIterator<Item = Future>` cannot be resolved

## `lightning_background_processor`

- `process_events_async`: is `async` (or `unsafe`, `extern` or variadic)
- `process_events_async_with_kv_store_sync`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning_invoice`

- `Bolt11ParseError::DescriptionDecodeError`: cannot be constructed: field `string::FromUtf8Error` has no (two-way) mapping
- `Bolt11ParseError::ParseAmountError`: cannot be constructed: field `ParseIntError` has no (two-way) mapping
- `RawBolt11Invoice.hrp`: field type `RawHrp` has no mapping
- `RawDataPart.tagged_fields`: field type `Vec<RawTaggedField>` has no mapping

## `lightning_liquidity`

- `LiquidityManager`: its generic parameters cannot all be resolved to mapped types
- `LiquidityManagerSync::lsps0_service_handler`: return type `Option<&LSPS0ServiceHandler>` has no mapping
- `LiquidityManagerSync::new`: is only implemented for `LiquidityManagerSync<ES, NS, CM, KS, DefaultTimeProvider, T>`, which is not the instantiation the object is mapped at

## `lightning_liquidity::lsps0::ser`

- `LSPSDateTime.0`: field type `chrono::DateTime<chrono::Utc>` has no mapping

## `lightning_liquidity::lsps1::service`

- `LSPS1ServiceHandler`: its generic parameters cannot all be resolved to mapped types

## `lightning_liquidity::lsps2::service`

- `LSPS2ServiceHandler`: its generic parameters cannot all be resolved to mapped types
