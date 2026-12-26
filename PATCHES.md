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
