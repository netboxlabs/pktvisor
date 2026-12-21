# Flow Stream Handler

This directory contains the Flow stream handler

It can attach to flow input streams and process and summarize general flow traffic.

[FlowStreamHandler.h](FlowStreamHandler.h) contains the list of metrics.

## Policy attributes

A policy that runs a flow handler can set `attributes` at the top level of the policy. Every flow series carries them, in the
OpenTelemetry push and in the Prometheus output. Only policy-level attributes apply to flow; there are no per-target
attributes. The attributes cannot reuse a label the flow handler sets (`device`, `device_interface`, `lat`, `lon`,
`conversation`, `geo_loc`, `asn`, `ip`, `port`, `ip_port`, `dscp`, `ecn`, `interface`, `sampling_rate`) or the common ones (`policy`,
`handler`, `tap`, `le`, `quantile`): the policy does not load. `device_map` is unchanged and still maps device addresses to
the `device` label. See the main [README](../../../README.md#policy-attributes).

## Sampling

Routers usually sample flow: they report 1 packet in N, and the counts in each flow record are of the sampled packets.
The flow handler multiplies the packets and bytes of each flow by its sampling rate, so that the metrics show the
traffic that crossed the device. `sample_rate_scaling: false` turns this off, and the counts are then shown as sent.

Where the handler finds the rate:

| Protocol | Rate |
| --- | --- |
| sFlow | the sampling rate of each sample |
| NetFlow v5 | the sampling interval in the datagram header. The 2 bits of sampling mode in front of it are ignored. |
| NetFlow v9 | the `SAMPLING_INTERVAL` (34) or `FLOW_SAMPLER_RANDOM_INTERVAL` (50) field of the record |
| IPFIX | the `samplingInterval` (34) or `samplerRandomInterval` (50) field of the record. Without it, `samplingPacketInterval` (305) and `samplingPacketSpace` (306) together, then `samplingProbability` (311): the first that gives a rate is used. |

A rate is a whole number from 1 to 4294967295. The rates that IPFIX gives as packets taken and skipped, or as a
probability, are rounded to the nearest whole number: a probability of 0.3 is 1 packet in 3. A rate field of 0 is no
rate. The scaled count of a flow record stops at 18446744073709551615 instead of wrapping.

The handler does not yet read the rate from NetFlow v9 and IPFIX options records, which is where most exporters send
it. For an exporter that sends no rate with its flows, set the rate of the device in `device_map`:

```yaml
device_map:
  192.0.2.1:
    name: router-a
    sample_rate: 1000
    interfaces: {}
```

`sample_rate` is a whole number from 1 to 4294967295: the device samples 1 packet in that many. It applies only to
NetFlow and IPFIX flows that carry no rate: a rate that the exporter sends is used instead. It applies when `enrichment`
is false too.

If the exporter sends a wrong rate, `sample_rate_override: true` makes `sample_rate` apply to all of the device's NetFlow
and IPFIX flows:

```yaml
device_map:
  192.0.2.1:
    name: router-a
    sample_rate: 1000
    sample_rate_override: true
    interfaces: {}
```

`sample_rate_override` needs a `sample_rate`. Neither applies to sFlow, which sends a rate with each sample.

Two metrics of each device show the rates in use:

- `top_sampling_rates`, with the label `sampling_rate`: the number of flow records that had each rate.
- `records_unknown_sampling_rate`: the number of flow records with no known rate. NetFlow and IPFIX records with no
  rate are counted as sent, so a device with many of them probably shows a small part of its traffic. An sFlow sample
  with a rate of 0 counts no packets and no bytes when `sample_rate_scaling` is on.

Both are in the `counters` group, which is on by default. The handler reports them when `sample_rate_scaling` is false
too. `topn_count` limits `top_sampling_rates`, but `topn_percentile_threshold` does not apply to it: a rate that few
records have is still shown.
