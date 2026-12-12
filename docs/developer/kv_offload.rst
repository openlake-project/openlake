===============================
KV Offload for Inference Engines
===============================

Overview
========

OpenLake can be used as an external Key-Value (KV) cache backend for
LLM inference workloads. Instead of storing KV cache entries entirely
inside the inference engine process, OpenLake manages KV metadata,
allocates cache slots, and provides lookup operations for previously
computed KV entries.

OpenLake supports two deployment modes:

* **Local KV offload**, where the inference engine communicates with a
  KV service running on the same machine.
* **Cross-node KV offload**, where KV cache is shared across machines
  using RDMA for low-latency communication.

By the end of this guide, you will understand:

* the KV offload architecture,
* the difference between local and RDMA-backed deployments,
* how OpenLake manages KV cache slots, and
* when to use each deployment model.

Prerequisites
=============

Before using OpenLake as a KV offload backend, ensure that you have:

* Built OpenLake successfully.
* Completed the development environment setup described in
  :doc:`environment_setup`.
* A working OpenLake configuration.
* RDMA-capable hardware if you plan to use cross-node KV offload.

For the vLLM connector, set the same fixed ``PYTHONHASHSEED`` on every
worker before starting Python, for example ``PYTHONHASHSEED=0 vllm serve
<model> ...``. The connector accepts decimal integers from ``0`` through
``4294967295``; unset, empty, ``random``, and invalid values fail startup.
Changing this environment variable after Python has started does not
change that process's hash seed.

Model revisions and KV encodings in the vLLM cache
--------------------------------------------------

The vLLM connector namespaces cached KV by model name and the resolved
Hugging Face commit (``model_config.hf_config._commit_hash``), falling back
to the configured ``revision`` when no resolved commit is available.
The existing ``cache_prefix`` and compression format also remain isolated.

For local weights, or mutable revision names without a resolved commit,
set ``"openlake_model_revision": "weights-release-2026-10-31"`` in
``kv_connector_extra_config``. Change this value whenever the weights
change and use the same value on all workers serving those weights.
The connector does not hash weight files or detect in-place updates.

The namespace also includes settings that change the stored KV bytes without
changing the slot size: the model dtype, ``--kv-cache-dtype`` (``auto`` counts
as the model dtype and ``fp8`` as ``fp8_e4m3``),
``--kv-cache-dtype-skip-layers``, ``--mamba-cache-dtype``,
``--mamba-ssm-cache-dtype``, and ``--quantization`` with
``--quantization-config``. For example, a bfloat16 checkpoint with
``--dtype auto`` runs in float16 on V100/T4 and in bfloat16 on A100/H100, so
those fleets no longer share entries. The scheduler computes this namespace
and its workers use it.

vLLM sometimes changes the KV cache dtype on the workers while the model
loads. For example, sparse MLA backends for DeepSeek V3.2 and V4 store ``fp8``
(and on one backend ``auto``) as ``fp8_ds_mla``, and llm-compressor
checkpoints with a ``kv_cache_scheme`` turn ``auto`` into ``fp8``. The
scheduler reads these two changes from the KV cache specs the workers report,
so the namespace follows what the workers store whether or not they run in the
scheduler's process. One case remains: the scheduler sees only the first layer
of each group of same-type layers. If that layer is skipped by
``--kv-cache-dtype-skip-layers``, the change is missed when the workers run in
their own processes, so such a deployment does not share entries with one
whose worker runs in the engine-core process (vLLM's ``uni`` executor, the
default when TP, PP, prefill context parallelism and DP are all 1, or
``external_launcher``). This costs hits, not correctness. Other
backend-specific formats are not in the namespace; in vLLM v0.26 each of them
has its own slot size, which the server checks.

The connector does not detect every encoding difference. Use different
``cache_prefix`` values for deployments that differ in:

* KV memory layout, for example FlashAttention on H100 (NHD) and FlashInfer
  on B200 or the CPU backend (HND), or ``VLLM_KV_CACHE_LAYOUT``;
* the attention backend chosen for the same flags, for example on different
  GPUs;
* the fp8 format on ROCm (``float8_e4m3fnuz`` on MI300, ``float8_e4m3fn`` on
  newer GPUs);
* ``--cp-kv-cache-interleave-size`` or ``--dcp-kv-cache-interleave-size``
  when decode context parallelism is above 1;
* the speculative decoding draft model, ``hf_overrides``, or other options
  that change the model definition such as ``--hf-config-path`` and
  ``--model-impl``.

With ``--calculate-kv-scales`` each instance picks its own fp8 scales, so do
not share an external KV cache between such instances.

Changing which fields the namespace includes also changes its version, so
upgrading starts with a cold external KV cache instead of reusing entries
from the old namespace.

Hybrid models in the vLLM cache
-------------------------------

vLLM fills sliding window blocks outside the window, and Mamba ``align``
positions inside a prefill chunk, with its shared null block. The connector
does not store chunks whose source is the null block. Earlier versions did,
so the cache namespace version changed and upgrading from them starts with a
cold external KV cache.

This does not make Mamba ``align`` models safe. Treat an external KV cache on
them as not yet safe, for two reasons. With speculative decoding, vLLM moves
speculative state blocks after each prefill chunk without telling the
connector, so a prompt prefilled in more than one chunk stores a Mamba state
under the wrong prefix for every chunk after the first. And when a request
shares only part of its prefix with the warm local cache, vLLM can start its
Mamba state from the null block, and the result is stored.

KV Offload Architecture
=======================

OpenLake separates KV metadata management from inference execution.

Instead of allowing the inference engine to directly manage KV cache
allocation, OpenLake exposes a KV service responsible for:

* reserving cache slots,
* committing newly generated KV entries,
* looking up existing KV entries,
* releasing unused cache slots, and
* resetting the KV cache when required.

Depending on the deployment mode, KV cache storage is backed by either
shared memory or RDMA-accessible memory.
Local KV Offload
================

Local KV offload is intended for deployments where the inference engine
and OpenLake execute on the same host.

In this mode, OpenLake stores KV cache data in shared memory and exposes
a KV service over RPC. The inference engine communicates with the KV
service to allocate cache slots, publish newly generated entries, look
up previously computed entries, and release slots that are no longer
needed.

Using shared memory avoids unnecessary data copies while allowing the
inference engine and OpenLake to operate as separate processes.

KV Cache Lifecycle
==================

A typical KV cache request follows this sequence:

1. **Reserve**

   The inference engine requests one or more available cache slots.

2. **Commit**

   After generating KV cache data, the inference engine commits the
   associated key hashes and slot mappings.

3. **Lookup**

   Future requests search for matching key hashes. If a matching entry
   exists, OpenLake returns the corresponding slot identifier.

4. **Release**

   When cached data is no longer required, the associated slots are
   released and become available for future allocations.

5. **Reset**

   The complete KV cache can be cleared when required by the runtime or
   during testing.

Cache Management
================

OpenLake tracks KV cache entries using a slot-based allocation model.

Each slot represents a fixed-size cache region. The KV service manages
slot allocation, lookup, and reclamation without requiring the inference
engine to implement its own cache management logic.

When capacity becomes constrained, OpenLake reclaims expired
reservations and recycles available slots for future requests.
Cross-Node KV Offload
=====================

For distributed inference deployments, OpenLake supports KV offload over
RDMA. In this configuration, KV cache metadata remains centrally managed
while remote systems access cache slots using RDMA-capable networking.

Compared to a local shared-memory deployment, RDMA enables multiple
nodes to participate in KV cache operations while minimizing CPU
overhead and reducing data movement across the network.

During startup, the KV service initializes an RDMA-backed slab,
registers the memory region, and publishes the metadata required by
remote clients to access the registered memory.

The published metadata includes:

* the base address of the registered memory region,
* the RDMA remote key (RKey), and
* the configured KV slot size.

Inference runtimes use this information to perform KV cache operations
without relying on shared memory.

RDMA Request Flow
=================

When RDMA mode is enabled, KV operations are exchanged using the RDMA
transport instead of the local shared-memory control path.

Supported operations include:

* Reserve
* Commit
* Lookup
* Release
* Reset

Each request is processed by the KV engine before the corresponding
response is returned to the requesting runtime.

Choosing a Deployment Mode
==========================

Choose **Local KV Offload** when:

* the inference engine and OpenLake execute on the same machine,
* shared memory is available, and
* a simple development or evaluation environment is sufficient.

Choose **Cross-Node KV Offload** when:

* inference workloads span multiple machines,
* RDMA networking is available, and
* low-latency remote KV cache access is required.

Next Steps
==========

After understanding the KV offload architecture, you can integrate
OpenLake into your inference workflow and select the deployment model
that best matches your environment.