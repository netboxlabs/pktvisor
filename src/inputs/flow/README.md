# Flow Stream Input

This directory contains the flow input tap. It receives sFlow (v2, v4 and v5), or NetFlow (v1, v5, v7 and v9) and IPFIX,
as its `flow_type` says.

## Datagrams that cannot be decoded

The input refuses a datagram it cannot decode: no flow of it reaches the handlers. It counts each in `packet_errors`, one
total for the input, which the tap's information shows. It also tells the flow handlers which exporter sent it and why it
failed, and they count it for that exporter in `datagrams_failed` (see the
[flow handler](../../handlers/flow/README.md#datagrams)). The reason is one of:

| Reason | The datagram |
| --- | --- |
| `truncated` | ends before the data it declares. |
| `unsupported_version` | has a version the input does not decode. It is usually another protocol: NetFlow or IPFIX sent to an sFlow input, or sFlow sent to a NetFlow one. |
| `malformed` | does not follow the protocol in some other way. |

The exporter of a NetFlow or IPFIX datagram is the address it came from. The exporter of an sFlow datagram is the agent
address inside it, as for one that decodes. If the datagram fails before that address has been read, as every datagram of
another protocol does, the exporter is the address it came from.

These are not failures:

- **A data set whose template has not arrived.** NetFlow v9 and IPFIX exporters describe their data in templates, which
  they send from time to time. Until the first one arrives, the input skips the data sets that need it, and reads the rest
  of the datagram. It counts each one skipped, and the flow handlers report them in `sets_without_template`. A data set of
  an options template that has not arrived is counted too: only the template would tell the two apart.
- **A datagram with no flows,** such as one that carries only templates.
- **An options template that cannot be read.** It is skipped, and the rest of the datagram is read.
