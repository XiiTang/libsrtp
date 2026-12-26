# Boundless patches

## Bound private wildcard stream admission

Stock libSRTP clones wildcard state at each RTP and SRTCP packet entry,
including the GCM variants. Inbound clones occur after authentication.
There is no stream population limit in those paths. Keep their authentication
and ownership order and route all packet-driven clones through the private
runtime admission in `srtp_clone_packet_stream`. A context otherwise using
the stock API retains its existing policy.

New private stream admissions are capped at 4,096. For a preset context the
other cap is the number of records that can fit the existing 16 MiB restore
envelope using the actual replay window and extension list offsets. The
versioned importer admits old stream records under the size envelope and
initializes the count from verified data. Successful existing-stream
operations continue at capacity with their replay history.

`runtime_state` exercises the shared clone paths for AES-ICM and GCM,
RTP and SRTCP. It checks forged input at capacity, authenticated refusal,
the snapshot bound, existing stream progress and replay rejection.

Regression evidence for 2836412 on macOS arm64: all 12 CTest cases passed,
including `runtime_state` and `runtime_dtls_lifetime`.

## Distinguish an inbound direction conflict

Upstream has no private bidirectional runtime owner. Its SRTCP receiver
returns `cant_check` when packet policy prevents validation. Use the same
result when the private owner cannot validate inbound RTP or SRTCP under a
local sender SSRC. Boundless `Session::prepare_inbound` can then discard
that packet without masking invalid arguments or ending the receiver.
Outbound conflicts still fail with `bad_param`. Neither refusal changes
stream direction. The `runtime_state` duplex test checks both directions
after restore and subsequent input under all three profiles.

## Retain the private state owner and exporter key lifetime

Upstream has no equivalent of the private API in `include/srtp_runtime.h`.
The GStreamer bridge calls it for both preset and DTLS keys. Keep these
parts together when carrying the fork forward.

- `e3bd57c` supplies the portable preset snapshot and restore entry points.
  Boundless Access saves the packet indices, replay windows, stream state
  and usage before releasing a result. Restoring only a key would lose
  that history. Keep the terminal index checks. The caller protects the
  snapshot and owns exclusive use. CTest `runtime_state` checks round
  trips, subsequent packets and rejection of inconsistent state.
- `26eeaf2` keeps both directions of a preset key under one owner with
  distinct SSRC directions and shared usage, including after restore.
  The duplex cases in `runtime_state` cover the direction and usage rules.
- `df08b52` supplies the non-exportable, single-direction DTLS constructor.
  Each exporter key's RTP and RTCP allowances span its sources.
  `runtime_dtls_lifetime` checks exhaustion across a source change.
- `6ed2117` includes that constructor in `srtp.def` for Windows DLL
  consumers. Check Windows linkage and the direct DTLS-SRTP peer path
  when changing exports. The C lifetime test includes the implementation
  directly and cannot establish DLL export coverage.
