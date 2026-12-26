==================
Cluster Operations
==================

Overview
========

This guide describes operational workflows for starting a local OpenLake
cluster, inspecting cluster topology, checking node health, and
troubleshooting common issues.

Starting a Cluster
==================

OpenLake provides the `cluster up` command for starting a cluster from
a configuration file.

.. note::

   The ``cluster up`` command is intended primarily for local single-node
   development and testing workflows.

.. code-block:: bash

   openlake cluster up --config openlake.toml

Checking Cluster Status
=======================

The `cluster status` command checks whether configured nodes are
reachable.

.. code-block:: bash

    openlake cluster status --config openlake.toml

Example output:

.. code-block:: text

   [node   0] up    127.0.0.1:9000
   [node   1] DOWN  127.0.0.1:9001

openlake cluster status: 1 / 2 nodes alive

Viewing Cluster Topology
========================

The `cluster topology` command displays the cluster layout declared
in the configuration file.

.. code-block:: bash

    openlake cluster topology --config openlake.toml

The output includes:

* Node identifiers
* Disk counts
* RPC addresses

Monitoring Node Health
======================

The topology command can optionally probe nodes and report liveness.

When `--probe` is specified, OpenLake attempts to contact each
configured node and reports whether the node is currently reachable.

.. code-block:: bash

    openlake cluster topology 
    --config openlake.toml 
    --probe

This adds a status column indicating whether each node is reachable.

Securing the RPC Port
=====================

``rpc_addr`` (9100 in the storage samples, 9091 in the Helm chart, 9400 for KV
nodes) carries disk, lock and KV cache operations between trusted processes.
Set the same secret on every node and every KV client, including vLLM workers:

.. code-block:: bash

   mkdir -p /etc/openlake && (umask 077; openssl rand -hex 32 > /etc/openlake/rpc-secret)
   export OPENLAKE_RPC_SECRET_FILE=/etc/openlake/rpc-secret

The user OpenLake runs as must be able to read the file. ``OPENLAKE_RPC_SECRET``
takes the value itself and wins if both are set. A node without a secret still
starts, but logs a warning when ``rpc_addr`` is not a loopback address. With the
check on, this prints ``401`` (use ``https`` and ``--cacert`` with ``rpc_tls``):

.. code-block:: bash

   curl -s -o /dev/null -w '%{http_code}' -X POST http://NODE:9100/v1/rpc

Keep the port private even with a secret. Without ``rpc_tls`` the secret and
the data cross the network in clear text, so anyone who can observe the traffic
can reuse the secret. KV clients do not support ``rpc_tls``. The secret does
not cover the RDMA and UCX transports, including the control operations they
carry, or the telemetry port (``rpc_addr`` port plus one). Keep them private too.

To turn the check on in a running storage cluster, restart one node at a time and
wait until it answers S3 requests before the next one:

#. Give each node the secret and ``rpc_auth_permissive = true``, above the first
   ``[table]`` in the config file. Nodes now send the secret but do not check it.
#. Remove ``rpc_auth_permissive``.

To change the secret, set ``rpc_auth_permissive = true`` on every node first,
then follow the same steps with the new value.

KV nodes lose their cache and their clients when they restart, so permissive
mode does not help there. Set the secret on the nodes and the clients, restart
the nodes, then restart every client, including vLLM.

Object keys with a ``.`` or ``..`` segment are refused. Before upgrading, copy such
objects to other names and delete the originals. Address them by the key they were
written with, because a listing can omit them or show a name that does not work.

Troubleshooting
===============

No Nodes Configured
-------------------

If the configuration file declares zero nodes, OpenLake reports that no
cluster was detected.

Verify that the configuration file contains valid node definitions.

Nodes Reported as DOWN
----------------------

A node may appear as DOWN if:

* The node process is not running.
* The configured address is incorrect.
* Network connectivity is unavailable.

Verify the node configuration and ensure the node process is running.

Cluster Startup Failures
------------------------

If `cluster up` fails to start:

* Verify the configuration file path.
* Check the OpenLake daemon logs.
* Confirm required ports are available.

Operational Workflow
====================

Typical development workflow:

#. Start the cluster.
#. Verify cluster status.
#. Inspect topology.
#. Probe node health when troubleshooting connectivity issues.
