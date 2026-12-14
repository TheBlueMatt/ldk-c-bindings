# Unmapped API

The public LDK API which the uniffi bindings do not expose (61 items), and why. This file is
written by the bindings generator alongside the generated sources; do not edit it by hand.

Not listed: API which LDK itself marks as not exported to bindings, and trait implementations (other
than `AsRef`/`Deref` and `TryFrom` implementations, which map as accessor methods and as fallible
constructors respectively, where one could not be mapped).
The methods of generic structs which are mapped as one object per concrete instantiation are listed
under those objects' names (the struct's name followed by those of the type arguments).
`MultiThreadedLockableScore` is exported as `AnyScore`, the handle of `Score` (which its parameter is bounded by). Its lock is
internal: its object fills every parameter bounded by `LockableScore`/`WriteableScore`, and its guards (`MultiThreadedScoreLockRead`/`MultiThreadedScoreLockWrite`) are
taken and released within each call.

## `lightning::blinded_path::payment`

- `ForwardNode`: its generic parameters cannot all be resolved to mapped types
- `ForwardTlvsInfo`: it is generic, or another type of the same name is already mapped

## `lightning::chain::chainmonitor`

- `ChainMonitor::process_pending_events_async`: is `async` (or `unsafe`, `extern` or variadic)
- `LockedChannelMonitor::process_pending_events_async`: (a method of `ChannelMonitor`, which `LockedChannelMonitor` derefs to) is `async` (or `unsafe`, `extern` or variadic)

## `lightning::chain::channelmonitor`

- `ChannelMonitor::process_pending_events_async`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::ln::channelmanager`

- `ChannelManager::process_pending_events_async`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::ln::funding`

- `AsyncFundingBuilder`: its generic parameters cannot all be resolved to mapped types
- `FundingBuilder::with_coin_selection_source`: its generic parameters `W: CoinSelectionSource + MaybeSend` cannot be resolved
- `FundingTemplate::rbf_prior_contribution`: is `async` (or `unsafe`, `extern` or variadic)
- `FundingTemplate::splice_in`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::ln::peer_handler`

- `PeerManager::new_channel_only`: is only implemented for `PeerManager<Descriptor, CM, IgnoringMessageHandler, OM, L, IgnoringMessageHandler, NS, SM>`, which is not the instantiation the object is mapped at
- `PeerManager::new_routing_only`: is only implemented for `PeerManager<Descriptor, ErroringMessageHandler, RM, IgnoringMessageHandler, L, IgnoringMessageHandler, NS, IgnoringMessageHandler>`, which is not the instantiation the object is mapped at

## `lightning::offers::flow`

- `OffersMessageFlow::create_invoice_builder_from_invoice_request_with_keys`: its generic parameter `F` is a closure (`Fn (u64, u32) -> Result<(PaymentHash, PaymentSecret), Bolt12SemanticError>`), which has no mapping
- `OffersMessageFlow::create_invoice_builder_from_invoice_request_without_keys`: its generic parameter `F` is a closure (`Fn (u64, u32) -> Result<(PaymentHash, PaymentSecret), Bolt12SemanticError>`), which has no mapping
- `OffersMessageFlow::create_invoice_builder_from_refund`: its generic parameter `F` is a closure (`Fn (u64, u32) -> Result<(PaymentHash, PaymentSecret), Bolt12SemanticError>`), which has no mapping

## `lightning::offers::invoice`

- `InvoiceBuilder`: the methods of `OffersMessageFlow` returning it return different instantiations of it (`<lightning::offers::invoice::DerivedSigningPubkey>` and `<lightning::offers::invoice::ExplicitSigningPubkey>`), while a view is of a single native type

## `lightning::offers::merkle`

- `TaggedHash as AsRef<TaggedHash>`: the impl is reflexive: the accessor would return a copy of the object itself
- `sign_message`: its generic parameters `F, T` cannot be resolved

## `lightning::offers::offer`

- `CurrencyCode as AsRef<[u8]>`: its accessor would be named `as_bytes`, which another method of the object is already named
- `OfferBuilder::metadata`: is only implemented for `OfferBuilder<'a, ExplicitMetadata, secp256k1::SignOnly>`, which is not the instantiation (`OfferBuilder<'_, lightning::offers::offer::DerivedMetadata, bitcoin::secp256k1::All>`) its view is exported at
- `OfferBuilder::new`: is only implemented for `OfferBuilder<'a, ExplicitMetadata, secp256k1::SignOnly>`, which is not the instantiation (`OfferBuilder<'_, lightning::offers::offer::DerivedMetadata, bitcoin::secp256k1::All>`) its view is exported at

## `lightning::offers::refund`

- `RefundBuilder::new`: is only implemented for `RefundBuilder<'a, secp256k1::SignOnly>`, which is not the instantiation (`RefundBuilder<'_, bitcoin::secp256k1::All>`) its view is exported at

## `lightning::onion_message::messenger`

- `OnionMessenger::process_pending_events_async`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::routing::gossip`

- `P2PGossipSync::network_graph`: return type `&G` has no mapping

## `lightning::routing::router`

- `BlindedPathCandidate`: it borrows from another object, and has no methods for a view of it to offer
- `FirstHopCandidate`: it borrows from another object, and has no methods for a view of it to offer
- `OneHopBlindedPathCandidate`: it borrows from another object, and has no methods for a view of it to offer
- `PrivateHopCandidate`: it borrows from another object, and has no methods for a view of it to offer
- `PublicHopCandidate`: it borrows from another object through its field `info: DirectedChannelInfo<'a>`, which is neither a plain reference (or an `Option` of one) nor a lock guard
- `ScorerAccountingForInFlightHtlcs`: it borrows from another object, and has no methods for a view of it to offer

## `lightning::routing::scoring`

- `AnyScore::channel_penalty_msat`: `ScoreLookUp::channel_penalty_msat` takes an argument which cannot be built from a foreign value, so it cannot be called on the handle from foreign code (native code calls it on whatever the handle holds, and foreign implementations of `Score` are called with it)
- `AnyScoreLookUp::channel_penalty_msat`: `ScoreLookUp::channel_penalty_msat` takes an argument which cannot be built from a foreign value, so it cannot be called on the handle from foreign code (native code calls it on whatever the handle holds, and foreign implementations of `ScoreLookUp` are called with it)
- `CombinedScorer::local_only_scorer`: return type `&ProbabilisticScorer<G, L>` has no mapping
- `CombinedScorer::scorer`: return type `&ProbabilisticScorer<G, L>` has no mapping
- `ProbabilisticScoringFeeParameters.manual_node_penalties`: field type `HashMap<NodeId, u64>` has no mapping

## `lightning::sign`

- `ChangeDestinationSourceSyncWrapper as Deref<Target = Self>`: the impl is reflexive: the accessor would return a copy of the object itself

## `lightning::util::persist`

- `migrate_kv_store_data_async`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning::util::wakers`

- `Sleeper::from_futures`: its generic parameters `I: IntoIterator<Item = Future>` cannot be resolved

## `lightning_background_processor`

- `process_events_async`: is `async` (or `unsafe`, `extern` or variadic)
- `process_events_async_with_kv_store_sync`: is `async` (or `unsafe`, `extern` or variadic)

## `lightning_invoice`

- `Bolt11Invoice::tagged_fields`: return type `FilterMap<Iter<'_, RawTaggedField>, fn (&RawTaggedField) -> Option<&TaggedField>>` has no mapping
- `Bolt11ParseError::DescriptionDecodeError`: cannot be constructed: field `string::FromUtf8Error` has no (two-way) mapping
- `Bolt11ParseError::ParseAmountError`: cannot be constructed: field `ParseIntError` has no (two-way) mapping
- `InvoiceBuilder`: its generic parameters cannot all be resolved to mapped types
- `RawBolt11Invoice::from_raw`: argument `data: &[Fe32]` has no mapping
- `RawBolt11Invoice::known_tagged_fields`: return type `FilterMap<Iter<'_, RawTaggedField>, fn (&RawTaggedField) -> Option<&TaggedField>>` has no mapping
- `RawBolt11Invoice::sign`: its generic parameter `F` is a closure (`FnOnce (&Message) -> Result<RecoverableSignature, E>`), which has no mapping
- `RawBolt11Invoice::to_raw`: return type `(String, Vec<Fe32>)` has no mapping
- `RawHrp::to_hrp`: return type `bech32::Hrp` has no mapping
- `RawTaggedField::UnknownSemantics`: cannot be constructed: field `Vec<Fe32>` has no (two-way) mapping
- `SignedRawBolt11Invoice::known_tagged_fields`: (a method of `RawBolt11Invoice`, which `SignedRawBolt11Invoice` derefs to) return type `FilterMap<Iter<'_, RawTaggedField>, fn (&RawTaggedField) -> Option<&TaggedField>>` has no mapping
- `SignedRawBolt11Invoice::to_raw`: (a method of `RawBolt11Invoice`, which `SignedRawBolt11Invoice` derefs to) return type `(String, Vec<Fe32>)` has no mapping
- `TaggedField::tag`: return type `Fe32` has no mapping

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

## `lightning_liquidity::utils::time`

- `DefaultTimeProvider as Deref<Target = Self>`: the impl is reflexive: the accessor would return a copy of the object itself

## `lightning_rapid_gossip_sync`

- `RapidGossipSync::network_graph`: return type `&NG` has no mapping
